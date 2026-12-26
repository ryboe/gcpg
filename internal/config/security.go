package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ryboe/gcpg/internal/shellquote"
)

const maxConfigBytes = 4 << 20 // 4 MiB safety bound.

// openAndReadSecurely pins the parent directory via os.OpenRoot (after
// rejecting symlinked parent directories via Lstat + SameFile), validates
// directory and file ownership/permissions on open descriptors, and reads
// config.yaml relative to the pinned directory FD with O_NOFOLLOW to eliminate
// parent/leaf symlink traversal and TOCTOU hazards.
func openAndReadSecurely(path string) (data []byte, exists bool, err error) {
	root, err := openSecureParentDir(filepath.Dir(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() {
		_ = root.Close()
	}()

	base := filepath.Base(path)
	f, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || isSymlinkEscapeError(root, base) {
			return nil, false, fmt.Errorf("refusing to load symlinked config file %s: use a regular file or pass --config=<real-path>", shellquote.Sanitize(path))
		}
		return nil, false, fmt.Errorf("open config file %s: %w", shellquote.Sanitize(path), err)
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("close config file %s: %w", shellquote.Sanitize(path), cerr)
		}
	}()

	if err := validateOpenConfigFile(f, path); err != nil {
		return nil, false, err
	}

	data, err = readBounded(f, maxConfigBytes)
	if err != nil {
		return nil, false, fmt.Errorf("read config file %s: %w", shellquote.Sanitize(path), err)
	}
	return data, true, nil
}

func isSymlinkEscapeError(root *os.Root, base string) bool {
	info, err := root.Lstat(base)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func validateOpenConfigFile(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat config file %s: %w", shellquote.Sanitize(path), err)
	}
	mode := info.Mode()
	if !mode.IsRegular() {
		return fmt.Errorf("refusing to load non-regular config file %s (mode %s)", shellquote.Sanitize(path), mode)
	}
	if err := checkOwnerUID(info, path, false); err != nil {
		return err
	}
	if mode.Perm()&0o022 != 0 {
		fix := shellquote.FormatChmodCommand("600", path)
		return fmt.Errorf("config file %s has overly permissive mode %04o (group/world writable); run: %s",
			shellquote.Sanitize(path), mode.Perm(), fix)
	}
	return nil
}

func validateParentDir(dir string) error {
	root, err := openSecureParentDir(dir)
	if err != nil {
		return err
	}
	return root.Close()
}

func openSecureParentDir(dir string) (*os.Root, error) {
	linfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to trust symlinked config directory %s: use a real directory or pass --config=<real-path>", shellquote.Sanitize(dir))
	}
	if !linfo.IsDir() {
		return nil, fmt.Errorf("config parent path %s is not a directory", shellquote.Sanitize(dir))
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	if !os.SameFile(linfo, rootInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("config parent directory %s changed concurrently", shellquote.Sanitize(dir))
	}
	if err := validateParentDirInfo(rootInfo, dir); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

func validateParentDirInfo(info os.FileInfo, dir string) error {
	if !info.IsDir() {
		return fmt.Errorf("config parent path %s is not a directory", shellquote.Sanitize(dir))
	}
	if err := checkOwnerUID(info, dir, true); err != nil {
		return err
	}
	mode := info.Mode()
	if mode.Perm()&0o022 != 0 && mode&os.ModeSticky == 0 {
		fix := shellquote.FormatChmodCommand("700", dir)
		return fmt.Errorf("config parent directory %s has overly permissive mode %04o (group/world writable without sticky bit); run: %s",
			shellquote.Sanitize(dir), mode.Perm(), fix)
	}
	return nil
}

func checkOwnerUID(info os.FileInfo, path string, allowRoot bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	euid := uint32(os.Geteuid())
	if st.Uid == euid {
		return nil
	}
	if allowRoot && st.Uid == 0 {
		return nil
	}
	return fmt.Errorf("refusing to trust %s: owned by uid %d, expected uid %d", shellquote.Sanitize(path), st.Uid, euid)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("config file exceeds maximum size of %d bytes", limit)
	}
	return data, nil
}
