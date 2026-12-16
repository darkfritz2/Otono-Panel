package main

import "testing"

func TestDropLineRemovesOnlyTheAccountsJailLine(t *testing.T) {
	zz := jailFstabLine("/home/zz", "/var/lib/otono/jails/zz/home/zz")
	zzjail := jailFstabLine("/home/zzjail", "/var/lib/otono/jails/zzjail/home/zzjail")
	fstab := "UUID=1 / xfs defaults 0 0\n\n" + zz + "\n" + zzjail + "\n  " + zz + "  \n"
	got, changed := dropLine(fstab, zz)
	want := "UUID=1 / xfs defaults 0 0\n\n" + zzjail + "\n"
	if !changed || got != want {
		t.Fatalf("dropLine = %q, %v; want %q", got, changed, want)
	}
	if again, changed := dropLine(got, zz); changed || again != got {
		t.Fatalf("second drop changed the file: %q", again)
	}
	// A line that only starts with the account's line (another mount point) stays.
	other := zz + "x"
	if _, changed := dropLine(other+"\n", zz); changed {
		t.Fatal("a longer line matched")
	}
}
