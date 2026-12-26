package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Each detached session writes its result itself. The server can restart
// or the command can finish between two phone refreshes without losing it.
// Keep this separate from the live socket listing: a finished session can
// be inspected or started anew, never attached or sent keys.
type finishedSession struct {
	ID        string    `json:"id"`
	Command   string    `json:"command"`
	Dir       string    `json:"dir"`
	Created   time.Time `json:"created"`
	Ended     time.Time `json:"ended"`
	ExitCode  *int      `json:"exitCode,omitempty"`
	HasOutput bool      `json:"hasOutput"`
	Output    string    `json:"output,omitempty"`
}

const (
	maxFinished  = 100
	maxTailLines = 500
	maxTail      = 128 << 10
)

func historyDuration() time.Duration {
	v := os.Getenv("ZOXOT_HISTORY")
	if v == "off" {
		return 0
	}
	d, err := time.ParseDuration(v)
	// A typo should not delete prior results.
	if err != nil || d < 0 {
		return 24 * time.Hour
	}
	return d
}

func historyLines() int {
	n, err := strconv.Atoi(os.Getenv("ZOXOT_HISTORY_LINES"))
	if err != nil || historyDuration() == 0 {
		return 0
	}
	return max(0, min(n, maxTailLines))
}

// textTail runs the existing terminal scanner over the relay's bounded
// replay once at exit. No terminal controls, clipboard writes or image
// payloads go into the text. The ring holds at most n short lines.
func textTail(replay []byte, n int) string {
	if n <= 0 {
		return ""
	}
	lines := make([]string, min(n, maxTailLines))
	next := 0
	sc := NewScanner()
	sc.collectLine = func(line []byte) {
		lines[next] = cleanText(string(line))
		next = (next + 1) % len(lines)
	}
	_, _ = sc.Write(replay)
	sc.commitLine() // The last line needn't have a newline.
	var newest []string
	size := 0
	for i := range lines {
		line := lines[(next+len(lines)-1-i)%len(lines)]
		if line == "" || size+len(line)+1 > maxTail {
			break
		}
		newest = append(newest, line)
		size += len(line) + 1
	}
	slices.Reverse(newest)
	return strings.Join(newest, "\n")
}

func saveFinished(dir string, info SessionInfo, ended time.Time, waitErr error, output string) error {
	if historyDuration() == 0 {
		return nil
	}
	if err := ownDir(dir); err != nil {
		return err
	}
	folder := filepath.Join(dir, ".finished")
	if err := ensureDir(folder); err != nil {
		return err
	}
	f := finishedSession{ID: info.ID, Command: info.Command, Dir: info.Dir,
		Created: info.Created, Ended: ended.UTC(), HasOutput: output != ""}
	var ee *exec.ExitError
	switch {
	case waitErr == nil:
		f.ExitCode = new(int)
	case errors.As(waitErr, &ee) && ee.Exited():
		code := ee.ExitCode()
		f.ExitCode = &code
	}
	// Only the first line is needed by the list. The optional text
	// travels over the network only when a device requests one result.
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	b = append(append(b, '\n'), output...)
	name := fmt.Sprintf("%019d-%s.job", ended.UnixNano(), info.ID)
	if err := writeAtomic(filepath.Join(folder, name), b); err != nil {
		return err
	}
	_, err = finishedFiles(dir, time.Now())
	return err
}

var finishedFile = regexp.MustCompile(`^[0-9]{19}-[a-z0-9]{10}\.job$`)

// finishedFiles returns newest first and prunes by age and count. The
// timestamp in each name makes this independent of a server's lifetime,
// and atomic renames let many sessions finish concurrently.
func finishedFiles(dir string, now time.Time) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	if err := ownDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	folder := filepath.Join(dir, ".finished")
	if err := ownDir(folder); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	var paths []string
	keep := historyDuration()
	cutoff := now.Add(-keep)
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		name := e.Name()
		if !e.Type().IsRegular() || !finishedFile.MatchString(name) {
			continue
		}
		ts, err := strconv.ParseInt(name[:19], 10, 64)
		if err != nil {
			continue
		}
		path := filepath.Join(folder, name)
		if keep == 0 || len(paths) >= maxFinished || !time.Unix(0, ts).After(cutoff) {
			_ = os.Remove(path)
			continue
		}
		paths = append(paths, path)
	}
	return paths, nil
}

// PruneFinished expires results even when nobody has the app open.
func (m *Sessions) PruneFinished(ctx context.Context) {
	if m == nil || m.Dir == "" {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		_, _ = finishedFiles(m.Dir, time.Now())
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

func readFinished(path string, detail bool) (finishedSession, error) {
	var f finishedSession
	file, err := os.Open(path)
	if err != nil {
		return f, err
	}
	defer file.Close()
	r := bufio.NewReader(io.LimitReader(file, (64<<10)+maxTail))
	line, err := r.ReadBytes('\n')
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(line, &f); err != nil {
		return f, err
	}
	f.Output = ""
	if detail && f.HasOutput {
		b, err := io.ReadAll(io.LimitReader(r, maxTail))
		if err != nil {
			return f, err
		}
		f.Output = string(b)
	}
	return f, nil
}

func (s *Server) finished(w http.ResponseWriter, r *http.Request) {
	s.serveFinished(w, "")
}

func (s *Server) finishedDetail(w http.ResponseWriter, r *http.Request) {
	s.serveFinished(w, r.PathValue("id"))
}

func (s *Server) serveFinished(w http.ResponseWriter, id string) {
	var paths []string
	var err error
	if s.Sessions != nil {
		paths, err = finishedFiles(s.Sessions.Dir, time.Now())
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, errors.New("the computer couldn't read finished sessions"))
		return
	}
	list := make([]finishedSession, 0, len(paths))
	for _, path := range paths {
		// Select from names already checked. An id from a request is
		// never used as a file path.
		key := filepath.Base(path)[20:30]
		if id != "" && id != key {
			continue
		}
		f, err := readFinished(path, id != "")
		if err != nil || f.ID != key {
			continue
		}
		if id != "" {
			writeJSON(w, http.StatusOK, f)
			return
		}
		list = append(list, f)
	}
	if id != "" {
		writeError(w, http.StatusNotFound, errors.New("that result is no longer available"))
		return
	}
	writeJSON(w, http.StatusOK, list)
}
