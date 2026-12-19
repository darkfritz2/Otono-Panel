package main

// Picture tools of the File Manager (file.images): thumbnails, a smaller size, another
// format. A picture is hostile input, so the work runs in this binary as the account user
// ("otono-agent fm-image", like fm-archive), in a scope with a memory limit, and the size a
// picture claims is checked before any of it is decoded. Only the standard library: JPEG, PNG and
// GIF. Go cannot read or write WebP without another module.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/color/palette"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	imgMaxFiles = 200
	imgMaxBytes = 40 << 20
	// A progressive CMYK JPEG is the worst case: about 20 bytes for each pixel while it is decoded, so
	// 25 million pixels stay below imgMemory. Phones take 12 to 24.
	imgMaxPixels = 25_000_000
	imgMemory    = "800M"
	imgGoMemory  = "650MiB"
	imgMaxSide   = 10000
	// The helper stops by itself, so the answer still lists what was done; the scope's limit is the
	// net below it. The API waits 10 minutes for the agent.
	imgHelperTime = 4 * time.Minute
	imgScopeTime  = 5 * time.Minute
)

// imgTask is the order the agent gives the helper on stdin.
type imgTask struct {
	Home    string   `json:"home"`
	Dir     string   `json:"dir"`   // below Home
	Names   []string `json:"names"` // entries of Dir; empty: every picture in it
	Action  string   `json:"action"`
	Width   int      `json:"width"`
	Height  int      `json:"height"`
	Format  string   `json:"format"`
	Folder  string   `json:"folder"`
	Replace bool     `json:"replace"`
}

// imgResult is one line of the report. Output is empty when nothing was written.
type imgResult struct {
	Name   string `json:"name"`
	Output string `json:"output,omitempty"`
	Width  int    `json:"width,omitempty"`
	Height int    `json:"height,omitempty"`
	Before int64  `json:"before,omitempty"`
	After  int64  `json:"after,omitempty"`
	Reason string `json:"reason,omitempty"`
}

var (
	imgExt      = map[string]string{".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".gif": "gif"}
	imgFolderRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._ -]{0,63}$`)
	// One at a time on the server: each may use imgMemory, and small servers have no swap.
	imgSlot = make(chan struct{}, 1)
)

func init() {
	if len(os.Args) != 2 || os.Args[1] != "fm-image" {
		return
	}
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "fm-image must run as the account user")
		os.Exit(1)
	}
	// When the server runs out of memory this goes first, not MariaDB or a customer's site.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
	var t imgTask
	err := json.NewDecoder(os.Stdin).Decode(&t)
	if err == nil {
		err = imgRun(t, os.Stdout, time.Now().Add(imgHelperTime))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// check refuses a task with values out of range; the agent and the helper both run it.
func (t imgTask) check() error {
	switch t.Action {
	case "thumbs":
		if !imgFolderRE.MatchString(t.Folder) {
			return errors.New("invalid folder name")
		}
	case "resize":
	case "convert":
		if t.Format != "jpeg" && t.Format != "png" && t.Format != "gif" {
			return errors.New("the format must be JPEG, PNG or GIF")
		}
		return nil
	default:
		return errors.New("invalid action")
	}
	if t.Width < 1 || t.Height < 1 || t.Width > imgMaxSide || t.Height > imgMaxSide {
		return fmt.Errorf("width and height must be between 1 and %d", imgMaxSide)
	}
	return nil
}

// fileImages is the "file.images" operation: paths are entries of one folder, or one folder
// for all pictures in it (not those in its subfolders).
func fileImages(payload map[string]any) (map[string]any, error) {
	paths := stringList(payload["paths"])
	if len(paths) == 0 {
		paths = []string{str(payload, "path")}
	}
	if len(paths) > imgMaxFiles {
		return nil, fmt.Errorf("at most %d pictures at a time", imgMaxFiles)
	}
	number := func(key string) int { n, _ := payload[key].(float64); return int(n) }
	t := imgTask{Action: str(payload, "action"), Format: str(payload, "format"), Folder: str(payload, "folder"), Width: number("width"), Height: number("height"), Replace: boolValue(payload, "replace")}
	if err := t.check(); err != nil {
		return nil, err
	}
	username, parent := str(payload, "username"), ""
	for _, rel := range paths {
		home, abs, _, _, err := fileSafe(map[string]any{"username": username, "homeDir": payload["homeDir"], "path": rel})
		if err != nil {
			return nil, err
		}
		t.Home = home
		if len(paths) == 1 {
			if info, err := os.Lstat(abs); err == nil && info.IsDir() {
				parent = abs
				break
			}
		}
		if abs == home || (parent != "" && filepath.Dir(abs) != parent) {
			return nil, errors.New("choose pictures of one folder")
		}
		parent = filepath.Dir(abs)
		t.Names = append(t.Names, filepath.Base(abs))
	}
	var err error
	if t.Dir, err = filepath.Rel(t.Home, parent); err != nil {
		return nil, err
	}
	select {
	case imgSlot <- struct{}{}:
		defer func() { <-imgSlot }()
	case <-time.After(time.Minute):
		return nil, errors.New("the server is busy with other pictures; try again in a few minutes")
	}
	account, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	order, _ := json.Marshal(t)
	out, errOut := &cappedBuffer{limit: 1 << 20}, &cappedBuffer{limit: 16 << 10}
	runErr := scopeRun([]string{"--slice=user-" + account.Uid + ".slice", "--property=MemoryMax=" + imgMemory, "--property=TasksMax=64"}, t.Home, imgScopeTime,
		[]string{"HOME=" + t.Home, "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "GOMEMLIMIT=" + imgGoMemory}, bytes.NewReader(order), out, errOut,
		"/usr/sbin/runuser", "-u", username, "--", "/bin/sh", "-c", `umask 022 && exec nice -n 10 "$@"`, "otono-run", fmAgentBinary, "fm-image")
	// One line for each picture, written as it goes: what was done stays known when it was cut off.
	results := []any{}
	for _, line := range strings.Split(out.String(), "\n") {
		var r imgResult
		if json.Unmarshal([]byte(line), &r) == nil && r.Name != "" {
			results = append(results, r)
		}
	}
	answer := map[string]any{"results": results}
	if runErr != nil {
		why := lastLines(errOut.String(), 1)
		if why == "" {
			why = "stopped: too little memory or time for these pictures"
		}
		if len(results) == 0 {
			return nil, errors.New(why)
		}
		answer["stopped"] = why
	}
	return answer, nil
}

// imgRun does the task and writes one JSON line for each picture.
func imgRun(t imgTask, w io.Writer, deadline time.Time) error {
	if err := t.check(); err != nil {
		return err
	}
	home, err := os.OpenRoot(t.Home)
	if err != nil {
		return err
	}
	defer home.Close()
	dir, err := home.OpenRoot(t.Dir) // a link that leaves the home is refused by Root
	if err != nil {
		return err
	}
	defer dir.Close()
	names := t.Names
	if len(names) == 0 {
		entries, err := fs.ReadDir(dir.FS(), ".")
		if err != nil {
			return err
		}
		for _, e := range entries {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if _, ok := imgExt[ext]; (ok || ext == ".webp") && !strings.HasPrefix(e.Name(), ".") {
				names = append(names, e.Name())
			}
		}
		if len(names) == 0 {
			return errors.New("there are no pictures in this folder")
		}
		if len(names) > imgMaxFiles {
			return fmt.Errorf("the folder has %d pictures; at most %d at a time: choose some of them", len(names), imgMaxFiles)
		}
	}
	out := dir
	if t.Action == "thumbs" {
		if err := dir.Mkdir(t.Folder, 0755); err != nil && !errors.Is(err, fs.ErrExist) {
			return imgDiskError(err)
		}
		if info, err := dir.Lstat(t.Folder); err != nil || !info.IsDir() { // Lstat: a link is not a folder here
			return errors.New(t.Folder + " is not a folder")
		}
		if out, err = dir.OpenRoot(t.Folder); err != nil {
			return err
		}
		defer out.Close()
	}
	enc := json.NewEncoder(w)
	for _, name := range names {
		if time.Now().After(deadline) {
			return errors.New("the time is up; run it again for the other pictures")
		}
		r, err := imgOne(t, dir, out, name)
		r.Name = name
		if err != nil {
			err = imgDiskError(err)
			r = imgResult{Name: name, Reason: err.Error()}
		}
		if werr := enc.Encode(r); werr != nil {
			return werr
		}
		if errors.Is(err, errImgDisk) {
			return err // every other picture would fail the same way
		}
	}
	return nil
}

var errImgDisk = errors.New("the disk space of the account is used up")

// imgDiskError says in plain words that the quota or the disk is full.
func imgDiskError(err error) error {
	if errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.ENOSPC) {
		return errImgDisk
	}
	return err
}

// imgOne handles one picture of dir and writes the new one into out.
func imgOne(t imgTask, dir, out *os.Root, name string) (imgResult, error) {
	var r imgResult
	if !filepath.IsLocal(name) || strings.ContainsRune(name, '/') {
		return r, errors.New("invalid name")
	}
	ext := filepath.Ext(name)
	if strings.EqualFold(ext, ".webp") {
		return r, errors.New("WebP pictures are not supported")
	}
	if imgExt[strings.ToLower(ext)] == "" {
		return r, errors.New("not a JPEG, PNG or GIF picture")
	}
	// Lstat first: opening a FIFO would wait for ever, and a link is never followed.
	if info, err := dir.Lstat(name); err != nil {
		return r, errors.New("not found")
	} else if !info.Mode().IsRegular() {
		return r, errors.New("a link or special file, not a picture")
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r, errors.New("cannot be read")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return r, errors.New("not a file")
	}
	r.Before = info.Size()
	if info.Size() > imgMaxBytes {
		return r, fmt.Errorf("larger than %d MB", imgMaxBytes>>20)
	}
	conf, format, err := image.DecodeConfig(bufio.NewReader(f))
	if err != nil {
		return r, errors.New("not a JPEG, PNG or GIF picture, or damaged")
	}
	if conf.Width < 1 || conf.Height < 1 || int64(conf.Width)*int64(conf.Height) > imgMaxPixels {
		return r, fmt.Errorf("too large: %d × %d pixels, at most %d million are possible", conf.Width, conf.Height, imgMaxPixels/1_000_000)
	}
	if t.Action == "convert" && format == t.Format {
		return r, errors.New("has this format already")
	}
	turn := 1
	head := io.NewSectionReader(f, 0, info.Size())
	switch format {
	case "jpeg":
		turn = imgOrientation(head)
	case "gif":
		if imgAnimated(bufio.NewReader(head)) {
			return r, errors.New("an animated GIF: only still pictures can be changed")
		}
	case "png": // Go reads the first frame only: the others would be lost without a word
		if imgAnimatedPNG(bufio.NewReader(head)) {
			return r, errors.New("an animated PNG: only still pictures can be changed")
		}
	}
	w, h := conf.Width, conf.Height
	if turn >= 5 { // on its side: the limits are for the picture as it is seen
		w, h = h, w
	}
	target, replaces := name, false
	nw, nh := w, h
	base := strings.TrimSuffix(name, ext)
	outFormat := format
	switch t.Action {
	case "thumbs":
		nw, nh = imgFit(w, h, t.Width, t.Height)
	case "resize":
		if nw, nh = imgFit(w, h, t.Width, t.Height); nw == w && nh == h {
			return r, errors.New("is not larger than that")
		}
		if replaces = t.Replace; !replaces {
			target = fmt.Sprintf("%s-%dx%d%s", base, nw, nh, ext)
		}
	case "convert":
		outFormat = t.Format
		target = base + map[string]string{"jpeg": ".jpg", "png": ".png", "gif": ".gif"}[outFormat]
		// A file whose name already says the new format, but whose content does not: renew it in place.
		if target == name {
			if replaces = t.Replace; !replaces {
				return r, errors.New("a file of the new name already exists: " + target)
			}
		}
	}
	if !replaces {
		if _, err := out.Lstat(target); err == nil {
			return r, errors.New("a file of the new name already exists: " + target)
		}
	}
	src, _, err := image.Decode(bufio.NewReader(io.NewSectionReader(f, 0, info.Size())))
	if err != nil {
		return r, errors.New("damaged")
	}
	var pal color.Palette
	if colors, ok := src.(*image.Paletted); ok {
		pal = colors.Palette
	}
	if full := image.Rect(0, 0, conf.Width, conf.Height); src.Bounds() != full {
		// A GIF's picture may cover only a part of its canvas, and the sizes are the canvas's.
		canvas := image.NewRGBA(full)
		draw.Draw(canvas, full, src, full.Min, draw.Src)
		src = canvas
	}
	sw, sh := nw, nh
	if turn >= 5 {
		sw, sh = nh, nw
	}
	picture := imgScale(src, sw, sh)
	src = nil // a large one: the garbage collector may take it now
	picture = imgTurn(picture, turn)

	size, err := imgWrite(out, target, replaces, info.Mode().Perm(), func(w io.Writer) error { return imgEncode(w, picture, outFormat, pal) })
	if err != nil {
		return r, err
	}
	r.Output, r.Width, r.Height, r.After = target, nw, nh, size
	if t.Action == "thumbs" {
		r.Output = t.Folder + "/" + target
	}
	if t.Action == "convert" && t.Replace && target != name {
		if err := dir.Remove(name); err != nil {
			r.Reason = "the old picture could not be removed"
		}
	}
	return r, nil
}

// imgFit is the size of a w × h picture inside maxW × maxH; a picture is never made larger.
func imgFit(w, h, maxW, maxH int) (int, int) {
	if w <= maxW && h <= maxH {
		return w, h
	}
	if int64(w)*int64(maxH) > int64(h)*int64(maxW) {
		return maxW, max(1, int((int64(h)*int64(maxW)+int64(w)/2)/int64(w)))
	}
	return max(1, int((int64(w)*int64(maxH)+int64(h)/2)/int64(h))), maxH
}

// imgScale copies src into a new picture of w × h, at most its own size: each new pixel is the
// average of the area it covers. The colour values are premultiplied, so transparent pixels
// bring no colour of their own.
// shortcut: averages the stored values, not linear light; convert them if dark fine patterns matter.
func imgScale(src image.Image, w, h int) *image.RGBA {
	b := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	at, _ := src.(image.RGBA64Image)
	if at == nil { // all decoders of the standard library return one
		c := image.NewRGBA(b)
		draw.Draw(c, b, src, b.Min, draw.Src)
		at = c
	}
	if w == b.Dx() && h == b.Dy() {
		draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Src)
		return dst
	}
	sx, sy := float64(w)/float64(b.Dx()), float64(h)/float64(b.Dy())
	row, sum, next := make([]float64, 4*w), make([]float64, 4*w), make([]float64, 4*w)
	flush := func(y int) {
		for i, v := range sum {
			dst.Pix[y*dst.Stride+i] = uint8(min(255, v/257+0.5))
		}
		sum, next = next, sum
		clear(next)
	}
	// share splits what source pixel i covers between the new pixel it starts in and the one after.
	share := func(i int, scale float64, limit int) (int, float64, float64) {
		from, to := float64(i)*scale, float64(i+1)*scale
		first := min(int(from), limit-1)
		if edge := float64(first + 1); to > edge && first+1 < limit {
			return first, edge - from, to - edge
		}
		return first, to - from, 0
	}
	line := 0
	for y := 0; y < b.Dy(); y++ {
		clear(row)
		for x := 0; x < b.Dx(); x++ {
			c := at.RGBA64At(b.Min.X+x, b.Min.Y+y)
			first, part, rest := share(x, sx, w)
			i := 4 * first
			row[i] += part * float64(c.R)
			row[i+1] += part * float64(c.G)
			row[i+2] += part * float64(c.B)
			row[i+3] += part * float64(c.A)
			if rest > 0 {
				row[i+4] += rest * float64(c.R)
				row[i+5] += rest * float64(c.G)
				row[i+6] += rest * float64(c.B)
				row[i+7] += rest * float64(c.A)
			}
		}
		first, part, rest := share(y, sy, h)
		if first > line {
			flush(line)
			line = first
		}
		for i, v := range row {
			sum[i] += part * v
			if rest > 0 {
				next[i] += rest * v
			}
		}
	}
	flush(line)
	return dst
}

// imgTurn applies an EXIF orientation (1 to 8), because the new file does not carry the mark.
func imgTurn(src *image.RGBA, turn int) *image.RGBA {
	if turn < 2 || turn > 8 {
		return src
	}
	w, h := src.Rect.Dx(), src.Rect.Dy()
	nw, nh := w, h
	if turn >= 5 {
		nw, nh = h, w
	}
	dst := image.NewRGBA(image.Rect(0, 0, nw, nh))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			nx, ny := x, y
			switch turn {
			case 2:
				nx = w - 1 - x
			case 3:
				nx, ny = w-1-x, h-1-y
			case 4:
				ny = h - 1 - y
			case 5:
				nx, ny = y, x
			case 6:
				nx, ny = h-1-y, x
			case 7:
				nx, ny = h-1-y, w-1-x
			case 8:
				nx, ny = y, w-1-x
			}
			copy(dst.Pix[ny*dst.Stride+4*nx:][:4], src.Pix[y*src.Stride+4*x:][:4])
		}
	}
	return dst
}

// imgOrientation reads the orientation from a JPEG's EXIF block: 1 (upright) when there is none
// or it makes no sense. Every offset comes from the file and is checked against the block.
func imgOrientation(r io.Reader) int {
	head, _ := io.ReadAll(io.LimitReader(r, 256<<10)) // the EXIF block is one of the first
	for i := 2; i+4 <= len(head) && head[i] == 0xFF; {
		marker, size := head[i+1], int(binary.BigEndian.Uint16(head[i+2:]))
		if marker == 0xDA || size < 2 || i+2+size > len(head) {
			return 1
		}
		block := head[i+4 : i+2+size]
		i += 2 + size
		if marker != 0xE1 || !bytes.HasPrefix(block, []byte("Exif\x00\x00")) {
			continue
		}
		tiff := block[6:]
		if len(tiff) < 8 {
			return 1
		}
		var order binary.ByteOrder = binary.BigEndian
		if string(tiff[:2]) == "II" {
			order = binary.LittleEndian
		}
		at := int64(order.Uint32(tiff[4:]))
		if at+2 > int64(len(tiff)) {
			return 1
		}
		count := int64(order.Uint16(tiff[at:]))
		for n := int64(0); n < count; n++ {
			entry := at + 2 + 12*n
			if entry+12 > int64(len(tiff)) {
				return 1
			}
			if order.Uint16(tiff[entry:]) == 0x0112 {
				if v := int(order.Uint16(tiff[entry+8:])); v >= 1 && v <= 8 {
					return v
				}
				return 1
			}
		}
		return 1
	}
	return 1
}

// imgAnimatedPNG reports whether a PNG has the animation chunk, which stands before the pixels.
func imgAnimatedPNG(r *bufio.Reader) bool {
	if _, err := r.Discard(8); err != nil {
		return false
	}
	for {
		var chunk [8]byte // length and type
		if _, err := io.ReadFull(r, chunk[:]); err != nil {
			return false
		}
		switch string(chunk[4:]) {
		case "acTL":
			return true
		case "IDAT":
			return false
		}
		if _, err := io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint32(chunk[:4]))+4); err != nil { // 4: the checksum
			return false
		}
	}
}

// imgAnimated reports whether a GIF has more than one picture. It walks the blocks and decodes
// none: gif.DecodeAll would keep every frame in memory.
func imgAnimated(r *bufio.Reader) bool {
	head := make([]byte, 13)
	if _, err := io.ReadFull(r, head); err != nil {
		return false
	}
	table := func(flags byte) int {
		if flags&0x80 == 0 {
			return 0
		}
		return 3 << (flags&7 + 1)
	}
	if _, err := r.Discard(table(head[10])); err != nil {
		return false
	}
	for pictures := 0; ; {
		kind, err := r.ReadByte()
		if err != nil {
			return false
		}
		switch kind {
		case 0x21: // an extension: its label, then data blocks
			_, err = r.Discard(1)
		case 0x2C:
			if pictures++; pictures > 1 {
				return true
			}
			d := make([]byte, 9)
			if _, err = io.ReadFull(r, d); err == nil {
				_, err = r.Discard(table(d[8]) + 1)
			}
		default:
			return false
		}
		for err == nil {
			var size byte
			if size, err = r.ReadByte(); size == 0 {
				break
			}
			_, err = r.Discard(int(size))
		}
		if err != nil {
			return false
		}
	}
}

// imgEncode writes the picture. pal is the palette of the picture it came from, if it had one.
// shortcut: EXIF data and colour profiles are dropped; copy the profile if wide-gamut photos matter.
func imgEncode(w io.Writer, p *image.RGBA, format string, pal color.Palette) error {
	switch format {
	case "png":
		return png.Encode(w, p)
	case "jpeg": // it has no transparency: white behind it, or it would turn black
		if !p.Opaque() {
			flat := image.NewRGBA(p.Rect)
			draw.Draw(flat, p.Rect, image.White, image.Point{}, draw.Src)
			draw.Draw(flat, p.Rect, p, image.Point{}, draw.Over)
			p = flat
		}
		return jpeg.Encode(w, p, &jpeg.Options{Quality: 85})
	case "gif":
		if len(pal) == 0 {
			pal = palette.Plan9
			if !p.Opaque() {
				pal = append(color.Palette{color.Transparent}, palette.Plan9[:255]...)
			}
		}
		g := image.NewPaletted(p.Rect, pal)
		draw.FloydSteinberg.Draw(g, p.Rect, p, image.Point{})
		return gif.Encode(w, g, nil)
	}
	return errors.New("unknown format")
}

// imgWrite writes a new file next to its final name and then puts it there: renamed over the
// old picture, or linked, which fails when the name is taken. A full quota leaves the old one whole.
func imgWrite(root *os.Root, name string, replace bool, mode fs.FileMode, write func(io.Writer) error) (int64, error) {
	suffix, err := randomSecret()
	if err != nil {
		return 0, err
	}
	temp := ".otono-img-" + suffix[:12]
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	defer root.Remove(temp) // gone already after the rename
	b := bufio.NewWriterSize(f, 64<<10)
	if err = write(b); err == nil {
		err = b.Flush()
	}
	size := int64(0)
	if info, serr := f.Stat(); serr == nil {
		size = info.Size()
	}
	if cerr := f.Close(); err == nil { // a full quota can show only here
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	// The mode of the original, also for a copy: a private picture has no public thumbnail.
	if err := root.Chmod(temp, mode); err != nil {
		return 0, err
	}
	if replace {
		return size, root.Rename(temp, name)
	}
	if err := root.Link(temp, name); errors.Is(err, fs.ErrExist) {
		return 0, errors.New("a file of the new name already exists: " + name)
	} else if err != nil {
		return 0, err
	}
	return size, nil
}
