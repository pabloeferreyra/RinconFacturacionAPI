package pepper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	keyOne   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	keyTwo   = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
	keyThree = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
)

type fakeRequired []uint16

func (f fakeRequired) ActiveKeyVersions(context.Context) ([]uint16, error) {
	return []uint16(f), nil
}

type failingRequired struct{}

func (failingRequired) ActiveKeyVersions(context.Context) ([]uint16, error) {
	return nil, errors.New("required versions unavailable")
}

func writePepper(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantKey(t *testing.T, set *Set, version uint16, want string) {
	t.Helper()
	got, ok := set.Key(version)
	if !ok {
		t.Fatalf("Key(%d) = missing, want present", version)
	}
	if hexString := fmt.Sprintf("%x", got); hexString != want {
		t.Fatalf("Key(%d) = %s, want %s", version, hexString, want)
	}
}

func TestLoadSingleVersion(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	set, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	wantKey(t, set, 1, keyOne)
	if got := set.Versions(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("Versions() = %v, want [1]", got)
	}
	if got := set.ActiveVersion(); got != 1 {
		t.Fatalf("ActiveVersion() = %d, want 1", got)
	}
}

func TestLoadMultipleVersions(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v3", keyThree)
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	writePepper(t, dir, "rfk_pepper_v2", keyTwo)
	set, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 2, Required: fakeRequired{1, 2}})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	wantKey(t, set, 1, keyOne)
	wantKey(t, set, 2, keyTwo)
	wantKey(t, set, 3, keyThree)
	if got := fmt.Sprint(set.Versions()); got != "[1 2 3]" {
		t.Fatalf("Versions() = %s, want [1 2 3]", got)
	}
	if got := set.ActiveVersion(); got != 2 {
		t.Fatalf("ActiveVersion() = %d, want 2", got)
	}
}

func TestLoadAcceptsOneTrailingNewline(t *testing.T) {
	for _, tt := range []struct{ name, suffix string }{
		{"LF", "\n"},
		{"CRLF", "\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writePepper(t, dir, "rfk_pepper_v1", keyOne+tt.suffix)
			set, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			wantKey(t, set, 1, keyOne)
		})
	}
}

func TestLoadIgnoresForeignFiles(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	writePepper(t, dir, "notes.txt", "ignore me")
	writePepper(t, dir, "rfk_pepper", keyTwo)
	writePepper(t, dir, "rfk_mk_v1", keyTwo)
	writePepper(t, dir, "other_secret", keyTwo)
	set, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := fmt.Sprint(set.Versions()); got != "[1]" {
		t.Fatalf("Versions() = %s, want [1]", got)
	}
}

func TestLoadRejectsInvalidVersionSuffix(t *testing.T) {
	for _, name := range []string{
		"rfk_pepper_v",
		"rfk_pepper_vx",
		"rfk_pepper_v01",
		"rfk_pepper_v0",
		"rfk_pepper_v32768",
		"rfk_pepper_v1x",
		"rfk_pepper_v-1",
		"rfk_pepper_v 1",
		"rfk_pepper_v123456",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writePepper(t, dir, "rfk_pepper_v1", keyOne)
			writePepper(t, dir, name, keyTwo)
			_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
			if err == nil || !strings.Contains(err.Error(), "invalid version suffix") {
				t.Fatalf("Load() error = %v, want invalid version suffix", err)
			}
		})
	}
}

func TestLoadRejectsInvalidContent(t *testing.T) {
	tests := []struct{ name, content, want string }{
		{"short", keyOne[:63], "invalid length"},
		{"long", keyOne + "0", "invalid length"},
		{"empty", "", "invalid length"},
		{"uppercase", strings.ToUpper(keyOne), "invalid content"},
		{"outer space", " " + keyOne, "invalid length"},
		{"inner space", keyOne[:32] + " " + keyOne[33:], "invalid content"},
		{"non hex", strings.Repeat("z", 64), "invalid content"},
		{"two lines", keyOne + "\n" + keyTwo, "invalid length"},
		{"trailing blank line", keyOne + "\n\n", "invalid length"},
		{"bare carriage return", keyOne + "\r", "invalid length"},
		{"too large", strings.Repeat("a", maxFileSize+1), "file is too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writePepper(t, dir, "rfk_pepper_v1", tt.content)
			_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadRejectsDirectoryEntryNamedLikePepper(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "rfk_pepper_v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Load() error = %v, want not a regular file", err)
	}
}

func TestLoadRequiresActiveVersion(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 2, Required: fakeRequired{}})
	if err == nil || !strings.Contains(err.Error(), "active version 2 is not available") {
		t.Fatalf("Load() error = %v, want missing active version", err)
	}
}

func TestLoadRequiresVersionsOfActiveKeys(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{1, 3}})
	if err == nil || !strings.Contains(err.Error(), "version 3 required by active API keys") {
		t.Fatalf("Load() error = %v, want missing required version", err)
	}
}

func TestLoadRejectsRequiredVersionOutOfRange(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{0}})
	if err == nil || !strings.Contains(err.Error(), "required version 0 is out of range") {
		t.Fatalf("Load() error = %v, want out of range", err)
	}
}

func TestLoadWithoutActiveKeys(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	if _, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}}); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadRequiredSourceFailure(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: failingRequired{}})
	if err == nil || !strings.Contains(err.Error(), "pepper required versions") {
		t.Fatalf("Load() error = %v, want required versions failure", err)
	}
}

func TestLoadInvalidOptions(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	tests := []struct {
		name string
		opts Options
		want string
	}{
		{"empty directory", Options{ActiveVersion: 1, Required: fakeRequired{}}, "directory is required"},
		{"missing source", Options{Dir: dir, ActiveVersion: 1}, "required versions source is required"},
		{"active version zero", Options{Dir: dir, ActiveVersion: 0, Required: fakeRequired{}}, "out of range"},
		{"active version too high", Options{Dir: dir, ActiveVersion: 32768, Required: fakeRequired{}}, "out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(context.Background(), tt.opts)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadMissingDirectory(t *testing.T) {
	_, err := Load(context.Background(), Options{Dir: filepath.Join(t.TempDir(), "absent"), ActiveVersion: 1, Required: fakeRequired{}})
	if err == nil || !strings.Contains(err.Error(), "directory cannot be read") {
		t.Fatalf("Load() error = %v, want unreadable directory", err)
	}
}

func TestLoadDirectoryIsFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secrets")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(context.Background(), Options{Dir: file, ActiveVersion: 1, Required: fakeRequired{}})
	if err == nil || !strings.Contains(err.Error(), "directory cannot be read") {
		t.Fatalf("Load() error = %v, want unreadable directory", err)
	}
}

func TestKeyUnknownVersion(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	set, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if _, ok := set.Key(9); ok {
		t.Fatal("Key(9) reported a missing version as present")
	}
	var nilSet *Set
	if _, ok := nilSet.Key(1); ok {
		t.Fatal("nil Set reported a key")
	}
	if nilSet.ActiveVersion() != 0 || nilSet.Versions() != nil || fmt.Sprint(nilSet) != "<nil>" {
		t.Fatal("nil Set must stay safe and redacted")
	}
}

func TestKeyReturnsCopy(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	set, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	first, _ := set.Key(1)
	first[0] ^= 0xff
	second, _ := set.Key(1)
	if fmt.Sprintf("%x", second) != keyOne {
		t.Fatal("Key() returned a reference to the internal storage")
	}
}

func TestSetDoesNotExposeKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	writePepper(t, dir, "rfk_pepper_v1", keyOne)
	writePepper(t, dir, "rfk_pepper_v2", keyTwo)
	set, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 2, Required: fakeRequired{1, 2}})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	representations := []string{
		fmt.Sprintf("%v", set),
		fmt.Sprintf("%+v", set),
		fmt.Sprintf("%#v", set),
		set.String(),
		set.GoString(),
		fmt.Sprint(*set),
		fmt.Sprintf("%v", *set),
		fmt.Sprintf("%#v", *set),
	}
	for _, got := range representations {
		if strings.Contains(got, keyOne) || strings.Contains(got, keyTwo) {
			t.Fatalf("representation leaked key material: %s", got)
		}
		if strings.Contains(got, keyOne[:16]) || strings.Contains(got, keyTwo[:16]) {
			t.Fatalf("representation leaked part of a key: %s", got)
		}
		if !strings.Contains(got, "pepper.Set") {
			t.Fatalf("representation is not redacted: %s", got)
		}
	}
}

func TestLoadErrorsDoNotExposeContent(t *testing.T) {
	dir := t.TempDir()
	content := strings.Repeat("deadbeez", 8)
	writePepper(t, dir, "rfk_pepper_v1", content)
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err == nil {
		t.Fatal("Load() accepted an invalid pepper")
	}
	if strings.Contains(err.Error(), content) || strings.Contains(err.Error(), "deadbeef") {
		t.Fatalf("error exposed file content: %v", err)
	}
}

func TestLoadRejectsTooBroadPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not report POSIX file permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "rfk_pepper_v1")
	if err := os.WriteFile(path, []byte(keyOne), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err == nil || !strings.Contains(err.Error(), "permissions are too broad") {
		t.Fatalf("Load() error = %v, want permission rejection", err)
	}
}

func TestLoadRejectsUnreadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce POSIX read permissions for the owner")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read files regardless of permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "rfk_pepper_v1")
	if err := os.WriteFile(path, []byte(keyOne), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600)
	_, err := Load(context.Background(), Options{Dir: dir, ActiveVersion: 1, Required: fakeRequired{}})
	if err == nil || !strings.Contains(err.Error(), "cannot read file") {
		t.Fatalf("Load() error = %v, want read failure", err)
	}
}
