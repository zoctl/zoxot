package host

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Files go both ways between a device and the computer. A picture pasted
// in the app is saved in the server's folder and its path pasted into the
// session, the way a desktop terminal pastes a dropped file; and the app
// takes a file a session names, to save it on the device or in its cloud.
// A paired device has a shell here already, so neither gives it more.

const (
	// maxUpload is the biggest file a device sends.
	maxUpload = 32 << 20
	// maxDownload is the biggest file a device takes.
	maxDownload = 256 << 20
	// keepFiles is how long a sent file stays: long enough for a session
	// that names it to be continued days later.
	keepFiles = 30 * 24 * time.Hour
)

// uploadTimeout is how long a sent file may take to arrive, and
// downloadWrite how long one piece of a file may take to leave.
var (
	uploadTimeout = 2 * time.Minute
	downloadWrite = 30 * time.Second
)

var errEmptyFile = errors.New("that file is empty")

// DefaultFilesDir is where files sent by devices are kept: the user's
// cache folder, or ZOXOT_HOME's own when that's set (a demo, a test).
func DefaultFilesDir() (string, error) {
	if h := os.Getenv("ZOXOT_HOME"); h != "" {
		return filepath.Abs(filepath.Join(h, "pasted"))
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "zoxot", "pasted"), nil
}

var (
	fileExt     = regexp.MustCompile(`^\.[a-z0-9]{1,8}$`)
	fileUnnamed = regexp.MustCompile(`[^A-Za-z0-9_]+`)
)

// fileName is the name a sent file is saved under: what the device called
// it, cut down to letters, digits, - and _ (a path pasted into a shell
// needs no quoting), then the time, so names sort and don't collide.
func fileName(name string, now time.Time, n int) string {
	name = filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	ext := strings.ToLower(filepath.Ext(name))
	if !fileExt.MatchString(ext) {
		ext = ""
	}
	stem := name[:len(name)-len(ext)]
	stem = strings.Trim(fileUnnamed.ReplaceAllString(stem, "-"), "-")
	if len(stem) > 40 {
		stem = stem[:40]
	}
	if stem == "" {
		stem = "pasted"
	}
	stem += "-" + now.Format("20060102-150405")
	if n > 1 {
		stem += "-" + strconv.Itoa(n)
	}
	return stem + ext
}

// saveFile writes what r holds into dir under a name made from name, and
// returns its path. Files there older than keepFiles go first.
func saveFile(dir, name string, r io.Reader, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// Ours alone, whatever the umask or an older folder had.
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	pruneFiles(dir, now.Add(-keepFiles))
	var f *os.File
	for n := 1; ; n++ {
		var err error
		f, err = os.OpenFile(filepath.Join(dir, fileName(name, now, n)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || n >= 1000 {
			return "", err
		}
	}
	size, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && size == 0 {
		err = errEmptyFile
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// pruneFiles removes the files in dir last written before then.
func pruneFiles(dir string, then time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && info.ModTime().Before(then) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// putFile saves the request's body, a file from the device named by
// ?name=, and answers with the path it has on this computer.
func (s *Server) putFile(w http.ResponseWriter, r *http.Request) {
	if s.Files == "" {
		writeError(w, http.StatusNotImplemented, errors.New("this zoxot has nowhere to keep files"))
		return
	}
	// Like any body, it has a deadline to arrive by, lifted after.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(uploadTimeout))
	path, err := saveFile(s.Files, r.URL.Query().Get("name"), http.MaxBytesReader(w, r.Body, maxUpload), time.Now())
	_ = rc.SetReadDeadline(time.Time{})
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("that's more than the %d MB the computer takes", maxUpload>>20))
		return
	case errors.Is(err, errEmptyFile):
		writeError(w, http.StatusBadRequest, err)
		return
	case r.Context().Err() != nil:
		return
	case err != nil:
		s.logf("saving a file: %v", err)
		writeError(w, http.StatusInternalServerError, errors.New("the computer couldn't save it"))
		return
	}
	s.logf("saved %s", path)
	writeJSON(w, http.StatusCreated, map[string]string{"path": path})
}

// filePath is the file a device asks for: an absolute path, one under the
// home (~/), or one relative to dir, the folder its session is in.
func (s *Server) filePath(path, dir string) (string, error) {
	switch {
	case path == "":
		return "", errors.New("which file?")
	case path == "~" || strings.HasPrefix(path, "~/"):
		path = filepath.Join(s.Home, path[1:])
	case !filepath.IsAbs(path):
		if !filepath.IsAbs(dir) {
			return "", errors.New("files are absolute paths")
		}
		path = filepath.Join(dir, path)
	}
	return filepath.Clean(path), nil
}

// getFile sends the file at ?path=, relative to ?dir= when it isn't
// absolute.
func (s *Server) getFile(w http.ResponseWriter, r *http.Request) {
	path, err := s.filePath(r.URL.Query().Get("path"), r.URL.Query().Get("dir"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// A network share that stopped answering holds the open, as it does
	// a folder listing. Only a regular file is opened: a pipe's open
	// waits for its writer.
	done := make(chan opened, 1)
	go func() {
		info, err := os.Stat(path)
		switch {
		case err != nil:
		case info.IsDir():
			err = errIsFolder
		case !info.Mode().IsRegular():
			err = errNotFile
		case info.Size() > maxDownload:
			err = errBigFile
		}
		if err != nil {
			done <- opened{err: err}
			return
		}
		f, err := os.Open(path)
		done <- opened{f, info.Size(), err}
	}()
	var o opened
	select {
	case o = <-done:
	case <-time.After(foldersWait):
		go closeLate(done)
		writeError(w, http.StatusGatewayTimeout, errors.New(path+" didn't answer"))
		return
	case <-r.Context().Done():
		go closeLate(done)
		return
	}
	switch {
	case errors.Is(o.err, fs.ErrNotExist):
		writeError(w, http.StatusNotFound, errors.New("no file at "+path))
		return
	case errors.Is(o.err, errIsFolder), errors.Is(o.err, errNotFile):
		writeError(w, http.StatusBadRequest, errors.New(path+o.err.Error()))
		return
	case errors.Is(o.err, errBigFile):
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("%s is more than %d MB", path, maxDownload>>20))
		return
	case o.err != nil:
		writeError(w, http.StatusForbidden, errors.New("can't read "+path))
		return
	}
	defer o.f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(o.size, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	// The size said is the size sent, whatever is appended meanwhile, and
	// each piece has a deadline: a phone that left held the file open.
	rc := http.NewResponseController(w)
	src := io.LimitReader(o.f, o.size)
	buf := make([]byte, 256<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(downloadWrite))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			break
		}
	}
	_ = rc.SetWriteDeadline(time.Time{})
	s.logf("sent %s", path)
}

var (
	errIsFolder = errors.New(" is a folder")
	errNotFile  = errors.New(" isn't a file")
	errBigFile  = errors.New("too big")
)

// opened is a file to send, or why it can't be.
type opened struct {
	f    *os.File
	size int64
	err  error
}

// closeLate closes a file whose open answered after its request gave up.
func closeLate(done <-chan opened) {
	if o := <-done; o.f != nil {
		o.f.Close()
	}
}
