package fsconfine

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func isAllowedSystemRootSymlink(prefix string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if prefix != "/var" && prefix != "/tmp" && prefix != "/etc" {
		return false
	}
	st, err := os.Stat(prefix)
	return err == nil && st.IsDir()
}

// ValidateFilePath cleans path and splits it into directory and non-traversal filename components.
func ValidateFilePath(path string) (clean, dir, base string, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", "", "", errors.New("fsconfine: empty path")
	}
	clean = filepath.Clean(trimmed)
	dir = filepath.Dir(clean)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", "", "", fmt.Errorf("fsconfine: invalid filename %q", path)
	}
	return clean, dir, base, nil
}

// OpenConfinedParentDir descends from the filesystem root (or allowed Darwin system root)
// strictly via kernel-confined os.Root.Lstat + os.Root.OpenRoot, rejecting symlinked or
// non-directory ancestor segments while optionally creating missing directories with perm.
func OpenConfinedParentDir(parentDir string, perm os.FileMode, create bool) (root *os.Root, created bool, err error) {
	absDir, err := filepath.Abs(parentDir)
	if err != nil {
		return nil, false, fmt.Errorf("resolve confined directory %q: %w", parentDir, err)
	}
	cleaned := filepath.Clean(absDir)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	prefix := vol + string(filepath.Separator)
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, string(filepath.Separator))
	}

	rootPrefix := prefix
	startIdx := 0
	if len(parts) > 0 {
		candidate := filepath.Join(prefix, parts[0])
		if isAllowedSystemRootSymlink(candidate) {
			rootPrefix = candidate
			startIdx = 1
		}
	}

	root, err = os.OpenRoot(rootPrefix)
	if err != nil {
		return nil, false, fmt.Errorf("open confined root %q: %w", rootPrefix, err)
	}

	for _, seg := range parts[startIdx:] {
		if seg == "" || seg == "." {
			continue
		}
		st, lErr := root.Lstat(seg)
		if errors.Is(lErr, os.ErrNotExist) {
			if !create {
				_ = root.Close()
				return nil, false, os.ErrNotExist
			}
			if mkErr := root.Mkdir(seg, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				_ = root.Close()
				return nil, false, fmt.Errorf("create confined dir %q: %w", seg, mkErr)
			}
			created = true
			st, lErr = root.Lstat(seg)
		}
		if lErr != nil {
			_ = root.Close()
			return nil, false, fmt.Errorf("lstat confined dir %q: %w", seg, lErr)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, false, fmt.Errorf("refusing symlinked directory %s (segment %q)", parentDir, seg)
		}
		if !st.IsDir() {
			_ = root.Close()
			return nil, false, fmt.Errorf("path %s component %q is not a directory", parentDir, seg)
		}
		nextRoot, oErr := root.OpenRoot(seg)
		_ = root.Close()
		if oErr != nil {
			return nil, false, fmt.Errorf("descend confined dir %q: %w", seg, oErr)
		}
		root = nextRoot
	}
	return root, created, nil
}

// EnsureConfinedDir0700 ensures dir exists as a real, owned 0700 directory inside an
// os.OpenRoot-confined parent directory, refusing symlinks at any segment.
func EnsureConfinedDir0700(dir string, isOwned func(os.FileInfo) bool) (bool, error) {
	clean, parentDir, base, err := ValidateFilePath(dir)
	if err != nil {
		return false, err
	}
	parentRoot, createdParent, err := OpenConfinedParentDir(parentDir, 0700, true)
	if err != nil {
		return false, err
	}
	defer parentRoot.Close()

	fi, statErr := parentRoot.Lstat(base)
	if statErr != nil {
		if !os.IsNotExist(statErr) {
			return false, fmt.Errorf("lstat %s: %w", clean, statErr)
		}
		mkErr := parentRoot.Mkdir(base, 0700)
		if mkErr == nil {
			return true, nil
		}
		if !errors.Is(mkErr, os.ErrExist) {
			return false, fmt.Errorf("mkdir %s: %w", clean, mkErr)
		}
		// Lost creation race: re-stat and validate the existing entry below.
		fi, statErr = parentRoot.Lstat(base)
		if statErr != nil {
			return false, fmt.Errorf("lstat %s: %w", clean, statErr)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing symlinked directory %s", clean)
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("path %s exists and is not a directory", clean)
	}
	if isOwned != nil && !isOwned(fi) {
		return false, fmt.Errorf("refusing foreign-UID directory %s", clean)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
		if chErr := parentRoot.Chmod(base, 0700); chErr != nil {
			return false, fmt.Errorf("chmod 0700 %s: %w", clean, chErr)
		}
		return true, nil
	}
	return createdParent, nil
}

// OpenConfinedAppendFile opens or creates a regular file for append inside an os.OpenRoot-confined parent directory.
func OpenConfinedAppendFile(path string, perm os.FileMode) (*os.Root, *os.File, error) {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return nil, nil, err
	}
	root, _, err := OpenConfinedParentDir(dir, 0700, true)
	if err != nil {
		return nil, nil, fmt.Errorf("confine parent directory for %s: %w", clean, err)
	}
	if fi, lErr := root.Lstat(base); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			_ = root.Close()
			return nil, nil, fmt.Errorf("refusing symlinked or non-regular file %s", clean)
		}
	} else if !os.IsNotExist(lErr) {
		_ = root.Close()
		return nil, nil, fmt.Errorf("lstat %s: %w", clean, lErr)
	}
	f, err := root.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_APPEND, perm)
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("opened path %s is not a regular file", clean)
	}
	return root, f, nil
}

// WriteConfinedFileAtomic writes data to path via a sibling temp file + fsync + rename inside os.OpenRoot.
func WriteConfinedFileAtomic(path string, data []byte, perm os.FileMode) error {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return err
	}
	root, _, err := OpenConfinedParentDir(dir, 0700, true)
	if err != nil {
		return fmt.Errorf("confine parent directory for %s: %w", clean, err)
	}
	defer root.Close()

	if fi, lErr := root.Lstat(base); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite symlinked or non-regular file %s", clean)
		}
	} else if !os.IsNotExist(lErr) {
		return fmt.Errorf("lstat %s: %w", clean, lErr)
	}

	var suffix [8]byte
	if _, rErr := rand.Read(suffix[:]); rErr != nil {
		return fmt.Errorf("entropy failure: %w", rErr)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", base, hex.EncodeToString(suffix[:]))
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", clean, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpName, base); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

// ReadConfinedRegularFile reads up to maxBytes from a regular non-symlink file inside os.OpenRoot.
func ReadConfinedRegularFile(path string, maxBytes int64, validateFI func(os.FileInfo) error) ([]byte, error) {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return nil, err
	}
	root, _, err := OpenConfinedParentDir(dir, 0700, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	lfi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("insecure symlink detected for %s", clean)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("path %s is not a regular file", clean)
	}
	if validateFI != nil {
		if err := validateFI(lfi); err != nil {
			return nil, err
		}
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("opened path %s is not a regular file", clean)
	}
	if validateFI != nil {
		if err := validateFI(fi); err != nil {
			return nil, err
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", clean, maxBytes)
	}
	return data, nil
}

// RemoveConfinedFile unlinks a non-symlink, non-directory path inside an os.OpenRoot-confined parent directory.
func RemoveConfinedFile(path string) error {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return err
	}
	root, _, err := OpenConfinedParentDir(dir, 0700, false)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer root.Close()

	fi, err := root.Lstat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to remove symlinked file %s", clean)
	}
	if fi.IsDir() {
		return fmt.Errorf("refusing to remove directory %s", clean)
	}
	return root.Remove(base)
}
