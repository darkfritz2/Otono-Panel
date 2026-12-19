package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/color/palette"
	"image/gif"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// imgTest runs a task in a throwaway home with a folder "pics" and returns the report by name.
func imgTest(t *testing.T, task imgTask, files map[string][]byte) (string, map[string]imgResult) {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, "pics")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, imgAgain(t, home, task)
}

func imgAgain(t *testing.T, home string, task imgTask) map[string]imgResult {
	t.Helper()
	task.Home, task.Dir = home, "pics"
	var out bytes.Buffer
	if err := imgRun(task, &out, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	report := map[string]imgResult{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r imgResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		report[r.Name] = r
	}
	if left, _ := filepath.Glob(filepath.Join(home, "pics", ".otono-img-*")); len(left) > 0 {
		t.Errorf("temporary files left: %v", left)
	}
	return report
}

// halves is a picture whose left half is red and right half blue.
func halves(w, h int) *image.RGBA {
	m := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.RGBA{255, 0, 0, 255}
			if x >= w/2 {
				c = color.RGBA{0, 0, 255, 255}
			}
			m.SetRGBA(x, y, c)
		}
	}
	return m
}

func pngOf(m image.Image) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, m)
	return b.Bytes()
}

func jpegOf(m image.Image, orientation int) []byte {
	var b bytes.Buffer
	_ = jpeg.Encode(&b, m, &jpeg.Options{Quality: 95})
	if orientation == 0 {
		return b.Bytes()
	}
	tiff := []byte("Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00")
	tiff = append(tiff, byte(orientation), 0, 0, 0, 0, 0, 0)
	block := append([]byte{0xFF, 0xD8, 0xFF, 0xE1, 0, byte(len(tiff) + 2)}, tiff...)
	return append(block, b.Bytes()[2:]...)
}

func openPicture(t *testing.T, path string) (image.Image, string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, format, err := image.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	return m, format
}

// A decompression bomb is refused by the size it claims, before anything is decoded.
func TestImagesBomb(t *testing.T) {
	ihdr := []byte("IHDR\x00\x00\x00\x00\x00\x00\x00\x00\x08\x06\x00\x00\x00")
	binary.BigEndian.PutUint32(ihdr[4:], 60000)
	binary.BigEndian.PutUint32(ihdr[8:], 60000)
	bomb := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0d"), ihdr...)
	bomb = binary.BigEndian.AppendUint32(bomb, crc32.ChecksumIEEE(ihdr))
	wide := bytes.Clone(bomb) // 2^31-1 each way: the product must not overflow
	binary.BigEndian.PutUint32(wide[16:], 1<<31-1)
	binary.BigEndian.PutUint32(wide[20:], 1<<31-1)
	binary.BigEndian.PutUint32(wide[29:], crc32.ChecksumIEEE(wide[12:29]))
	_, report := imgTest(t, imgTask{Action: "resize", Width: 100, Height: 100, Replace: true}, map[string][]byte{"bomb.png": bomb, "wide.png": wide, "ok.png": pngOf(halves(200, 100))})
	if r := report["bomb.png"]; r.Output != "" || !strings.Contains(r.Reason, "too large") {
		t.Errorf("bomb: %+v", r)
	}
	if r := report["wide.png"]; r.Output != "" || r.Reason == "" {
		t.Errorf("wide: %+v", r)
	}
	if r := report["ok.png"]; r.Output != "ok.png" || r.Width != 100 || r.Height != 50 {
		t.Errorf("the picture after the bomb: %+v", r)
	}
}

func TestImagesNeverFollowLinks(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret.png")
	raw := pngOf(halves(300, 300))
	if err := os.WriteFile(secret, raw, 0600); err != nil {
		t.Fatal(err)
	}
	dir, _ := imgTest(t, imgTask{Action: "resize", Width: 10, Height: 10}, map[string][]byte{"a.png": raw})
	elsewhere := t.TempDir()
	for _, link := range [][2]string{{secret, "link.png"}, {elsewhere, "thumbs"}, {filepath.Join(elsewhere, "new.png"), "a-20x20.png"}} {
		if err := os.Symlink(link[0], filepath.Join(dir, link[1])); err != nil {
			t.Fatal(err)
		}
	}
	home := filepath.Dir(dir)
	for _, replace := range []bool{false, true} {
		report := imgAgain(t, home, imgTask{Action: "resize", Width: 20, Height: 20, Replace: replace, Names: []string{"link.png"}})
		if r := report["link.png"]; r.Output != "" || !strings.Contains(r.Reason, "link") {
			t.Errorf("a link as source: %+v", r)
		}
	}
	if r := imgAgain(t, home, imgTask{Action: "resize", Width: 20, Height: 20, Names: []string{"a.png"}})["a.png"]; r.Output != "" {
		t.Errorf("wrote through a link with the new name: %+v", r)
	}
	if err := imgRun(imgTask{Home: home, Dir: "pics", Action: "thumbs", Folder: "thumbs", Width: 9, Height: 9}, &bytes.Buffer{}, time.Now().Add(time.Minute)); err == nil {
		t.Error("the thumbnail folder may not be a link")
	}
	if left, _ := os.ReadDir(elsewhere); len(left) > 0 {
		t.Errorf("written outside: %v", left)
	}
	if now, _ := os.ReadFile(secret); !bytes.Equal(now, raw) {
		t.Error("the link's target changed")
	}
	if err := imgRun(imgTask{Home: home, Dir: "../", Action: "convert", Format: "png"}, &bytes.Buffer{}, time.Now().Add(time.Minute)); err == nil {
		t.Error("a folder outside the home was opened")
	}
}

func TestImagesThumbsKeepOriginals(t *testing.T) {
	raw := jpegOf(halves(400, 200), 0)
	task := imgTask{Action: "thumbs", Folder: "thumbnails", Width: 100, Height: 100}
	dir, report := imgTest(t, task, map[string][]byte{"a.jpg": raw, "small.png": pngOf(halves(20, 10)), "notes.txt": []byte("x"), "fake.gif": []byte("<?php ?>"), "new.webp": []byte("RIFF")})
	if r := report["a.jpg"]; r.Output != "thumbnails/a.jpg" || r.Width != 100 || r.Height != 50 {
		t.Errorf("thumbnail: %+v", r)
	}
	if r := report["small.png"]; r.Width != 20 || r.Height != 10 {
		t.Errorf("a small picture must not grow: %+v", r)
	}
	if _, ok := report["notes.txt"]; ok {
		t.Error("a folder run lists only pictures")
	}
	for _, name := range []string{"fake.gif", "new.webp"} {
		if r := report[name]; r.Output != "" || r.Reason == "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "a.jpg")); !bytes.Equal(now, raw) {
		t.Error("the original changed")
	}
	m, format := openPicture(t, filepath.Join(dir, "thumbnails", "a.jpg"))
	left, _, _, _ := m.At(10, 25).RGBA()
	_, _, right, _ := m.At(90, 25).RGBA()
	if format != "jpeg" || left < 0xe000 || right < 0xe000 {
		t.Errorf("%s: colours %x %x", format, left, right)
	}
	if r := imgAgain(t, filepath.Dir(dir), task)["a.jpg"]; !strings.Contains(r.Reason, "already exists") {
		t.Errorf("a second run overwrote: %+v", r)
	}
}

// Each orientation must give the same upright picture: red on the left, blue on the right.
func TestImagesOrientation(t *testing.T) {
	upright := halves(64, 32)
	for turn := 1; turn <= 8; turn++ {
		// The stored picture is the one that imgTurn makes upright: undo the turn (6 and 8 swap).
		undo := map[int]int{6: 8, 8: 6}[turn]
		if undo == 0 {
			undo = turn
		}
		dir, report := imgTest(t, imgTask{Action: "convert", Format: "png"}, map[string][]byte{"p.jpg": jpegOf(imgTurn(upright, undo), turn)})
		if r := report["p.jpg"]; r.Width != 64 || r.Height != 32 || r.Output != "p.png" {
			t.Fatalf("orientation %d: %+v", turn, r)
		}
		m, _ := openPicture(t, filepath.Join(dir, "p.png"))
		red, _, _, _ := m.At(8, 16).RGBA()
		_, _, blue, _ := m.At(56, 16).RGBA()
		if m.Bounds().Dx() != 64 || red < 0xd000 || blue < 0xd000 {
			t.Errorf("orientation %d is wrong", turn)
		}
	}
	// 6 means: turn the stored picture clockwise. Its top left goes to the top right.
	p := image.NewRGBA(image.Rect(0, 0, 2, 1))
	p.SetRGBA(0, 0, color.RGBA{1, 0, 0, 255})
	if q := imgTurn(p, 6); q.Bounds().Dx() != 1 || q.RGBAAt(0, 0).R != 1 {
		t.Error("orientation 6 turns the wrong way")
	}
	for _, raw := range []string{"", "\xff\xd8\xff\xe1", "\xff\xd8\xff\xe1\x00\x10Exif\x00\x00MM\x00\x2a\xff\xff\xff\xff", "\xff\xd8\xff\xe1\x00\x12Exif\x00\x00II\x2a\x00\x08\x00\x00\x00\xff\xff"} {
		if got := imgOrientation(strings.NewReader(raw)); got != 1 {
			t.Errorf("broken EXIF gave %d", got)
		}
	}
}

func TestImagesConvertAndReplace(t *testing.T) {
	clear := image.NewNRGBA(image.Rect(0, 0, 30, 30)) // transparent
	files := map[string][]byte{"a.png": pngOf(clear), "b.png": pngOf(halves(30, 30)), "b.jpg": []byte("the customer's")}
	dir, report := imgTest(t, imgTask{Action: "convert", Format: "jpeg", Replace: true, Names: []string{"a.png", "b.png"}}, files)
	if r := report["a.png"]; r.Output != "a.jpg" || r.Reason != "" {
		t.Errorf("convert: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.png")); !os.IsNotExist(err) {
		t.Error("the old picture is still there after replace")
	}
	m, format := openPicture(t, filepath.Join(dir, "a.jpg"))
	if red, _, _, _ := m.At(5, 5).RGBA(); format != "jpeg" || red < 0xf000 {
		t.Errorf("transparent became %x in %s, want white", red, format)
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "b.jpg")); report["b.png"].Output != "" || string(now) != "the customer's" {
		t.Errorf("another file was overwritten: %+v", report["b.png"])
	}
	if _, err := os.Stat(filepath.Join(dir, "b.png")); err != nil {
		t.Error("the source of a skipped picture is gone")
	}
}

func TestImagesGIF(t *testing.T) {
	frame := func() *image.Paletted { return image.NewPaletted(image.Rect(0, 0, 40, 40), palette.Plan9) }
	var still, moving bytes.Buffer
	_ = gif.Encode(&still, halves(40, 40), nil)
	_ = gif.EncodeAll(&moving, &gif.GIF{Image: []*image.Paletted{frame(), frame()}, Delay: []int{5, 5}})
	part := &gif.GIF{Image: []*image.Paletted{image.NewPaletted(image.Rect(10, 10, 14, 14), palette.Plan9)}, Delay: []int{0}, Config: image.Config{Width: 40, Height: 40, ColorModel: color.Palette(palette.Plan9)}}
	var partial bytes.Buffer
	if err := gif.EncodeAll(&partial, part); err != nil {
		t.Fatal(err)
	}
	_, report := imgTest(t, imgTask{Action: "resize", Width: 20, Height: 20, Replace: true}, map[string][]byte{"still.gif": still.Bytes(), "moving.gif": moving.Bytes(), "part.gif": partial.Bytes()})
	if r := report["still.gif"]; r.Width != 20 || r.Output != "still.gif" {
		t.Errorf("still: %+v", r)
	}
	if r := report["moving.gif"]; r.Output != "" || !strings.Contains(r.Reason, "animated") {
		t.Errorf("animated: %+v", r)
	}
	if r := report["part.gif"]; r.Width != 20 || r.Height != 20 {
		t.Errorf("a frame smaller than the canvas: %+v", r)
	}
}

func TestImagesScaleAverages(t *testing.T) {
	m := image.NewRGBA(image.Rect(0, 0, 101, 67)) // one colour must stay one colour at any ratio
	for i := range m.Pix {
		m.Pix[i] = 200
	}
	for _, size := range [][2]int{{1, 1}, {100, 66}, {33, 7}, {101, 1}} {
		for i, v := range imgScale(m, size[0], size[1]).Pix {
			if v != 200 {
				t.Fatalf("%v: byte %d is %d", size, i, v)
			}
		}
	}
	for _, c := range [][4]int{{4000, 3000, 800, 600}, {3000, 4000, 450, 600}, {10, 10, 10, 10}, {9000, 1, 800, 1}} {
		if w, h := imgFit(c[0], c[1], 800, 600); w != c[2] || h != c[3] {
			t.Errorf("fit %v: %d %d", c, w, h)
		}
	}
}

func TestImagesCheck(t *testing.T) {
	for _, bad := range []imgTask{{}, {Action: "thumbs", Width: 10, Height: 10}, {Action: "thumbs", Width: 10, Height: 10, Folder: "../x"}, {Action: "thumbs", Width: 10, Height: 10, Folder: ".."},
		{Action: "resize"}, {Action: "resize", Width: 10, Height: imgMaxSide + 1}, {Action: "convert", Format: "webp"}} {
		if bad.check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if fmt.Sprint((imgTask{Action: "thumbs", Width: 10, Height: 10, Folder: "thumbnails"}).check()) != "<nil>" {
		t.Error("a good task was refused")
	}
}

// An animated PNG is refused, and a copy of a private picture stays private.
func TestImagesAnimatedPNGAndMode(t *testing.T) {
	still := pngOf(halves(40, 40))
	chunk := append([]byte("acTL"), 0, 0, 0, 2, 0, 0, 0, 0)
	moving := append([]byte{}, still[:33]...) // the signature and IHDR
	moving = append(moving, 0, 0, 0, 8)
	moving = append(moving, chunk...)
	moving = binary.BigEndian.AppendUint32(moving, crc32.ChecksumIEEE(chunk))
	moving = append(moving, still[33:]...)
	dir, report := imgTest(t, imgTask{Action: "resize", Width: 20, Height: 20, Replace: true}, map[string][]byte{"moving.png": moving})
	if r := report["moving.png"]; r.Output != "" || !strings.Contains(r.Reason, "animated") {
		t.Errorf("animated: %+v", r)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "moving.png")); !bytes.Equal(raw, moving) {
		t.Error("the animated picture was changed")
	}
	if err := os.WriteFile(filepath.Join(dir, "private.png"), still, 0600); err != nil {
		t.Fatal(err)
	}
	r := imgAgain(t, filepath.Dir(dir), imgTask{Action: "resize", Width: 20, Height: 20, Names: []string{"private.png"}})["private.png"]
	if info, err := os.Stat(filepath.Join(dir, r.Output)); err != nil || r.Output == "" || info.Mode().Perm() != 0600 {
		t.Errorf("copy of a private picture: %+v %v", r, err)
	}
}
