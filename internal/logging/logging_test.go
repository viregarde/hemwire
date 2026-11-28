package logging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// readLines возвращает строки файла.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func TestLevelFiltering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	logger, err := New(Options{
		Level:         LevelInfo,
		File:          path,
		FileFormat:    FormatJSON,
		ConsoleFormat: FormatText,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	logger.Debug("debug message")
	logger.Info("info message")
	logger.Warn("warn message")
	logger.Error("error message")

	lines := readLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3: %v", len(lines), lines)
	}
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("the record is not valid JSON: %v (%q)", err, line)
		}
		if _, ok := record["msg"]; !ok {
			t.Errorf("the record has no message: %q", line)
		}
		if _, ok := record["level"]; !ok {
			t.Errorf("the record has no level: %q", line)
		}
	}
}

func TestStructuredAttributes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	logger.Info("session established", "client", "127.0.0.1", "target", "10.0.0.1:80", "bytes", 1024)

	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Fatalf("the record is not valid JSON: %v", err)
	}
	if record["msg"] != "session established" {
		t.Errorf("msg = %v, want session established", record["msg"])
	}
	if record["client"] != "127.0.0.1" {
		t.Errorf("client = %v, want 127.0.0.1", record["client"])
	}
	if record["target"] != "10.0.0.1:80" {
		t.Errorf("target = %v, want 10.0.0.1:80", record["target"])
	}
	if record["bytes"] != float64(1024) {
		t.Errorf("bytes = %v, want 1024", record["bytes"])
	}
}

func TestTextFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatText,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	logger.Info("hello", "key", "value")

	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	if !strings.Contains(lines[0], "msg=hello") {
		t.Errorf("the line has no message: %q", lines[0])
	}
	if !strings.Contains(lines[0], "key=value") {
		t.Errorf("the line has no attribute: %q", lines[0])
	}
}

func TestSetLevel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	logger.Debug("hidden")
	logger.SetLevel(LevelDebug)
	logger.Debug("shown")

	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "shown") {
		t.Errorf("the line does not contain the message: %q", lines[0])
	}
	if logger.Level() != LevelDebug {
		t.Errorf("Level() = %v, want debug", logger.Level())
	}
}

func TestRotateOnSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
		Rotation: Rotation{
			MaxSizeMB:  1,
			MaxBackups: 2,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	// Запись объёма больше предела ротации вызывает ротацию.
	payload := strings.Repeat("x", 600*1024)
	for i := 0; i < 4; i++ {
		logger.Info(payload)
	}

	entries := readDirEventually(t, dir)
	// Основной файл и не более двух архивов.
	if len(entries) > 3 {
		t.Errorf("got %d files, want at most 3: %v", len(entries), names(entries))
	}
	if len(entries) < 2 {
		t.Errorf("got %d files, want the rotated ones: %v", len(entries), names(entries))
	}
}

func TestRotateKeepsBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
		Rotation: Rotation{
			MaxSizeMB:  1,
			MaxBackups: 1,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	payload := strings.Repeat("y", 700*1024)
	for i := 0; i < 4; i++ {
		logger.Info(payload)
	}

	entries := readDirEventually(t, dir)
	// Основной файл и один архив.
	if len(entries) > 2 {
		t.Errorf("got %d files, want at most 2: %v", len(entries), names(entries))
	}
}

func TestManualRotate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	logger.Info("before rotation")
	if err := logger.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	logger.Info("after rotation")

	entries := readDirEventually(t, dir)
	if len(entries) < 2 {
		t.Errorf("got %d files, want the rotated one: %v", len(entries), names(entries))
	}
}

func TestConsoleAndFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	// Консольный вывод перенаправляется в файл, чтобы записи теста не
	// смешивались с выводом других пакетов.
	console, err := os.Create(filepath.Join(dir, "console.log"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer console.Close()
	restore := os.Stderr
	os.Stderr = console
	defer func() { os.Stderr = restore }()

	logger, err := New(Options{
		Level:         LevelInfo,
		File:          path,
		FileFormat:    FormatJSON,
		Console:       true,
		ConsoleFormat: FormatText,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	logger.Info("message", "key", "value")

	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	// В файле формат JSON, а не текстовый.
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Errorf("the record is not valid JSON: %v", err)
	}
}

func TestFileDirectoryCreated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "dir", "test.log")

	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	logger.Info("message")
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the log file was not created: %v", err)
	}
}

func TestInvalidFilePath(t *testing.T) {
	dir := t.TempDir()
	// Путь к существующему каталогу не может быть файлом журнала.
	if _, err := New(Options{Level: LevelInfo, File: dir}); err == nil {
		t.Error("expected an error for an invalid log file path")
	}
}

func TestConcurrentWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer logger.Close()

	const goroutines = 8
	const messages = 50

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < messages; j++ {
				logger.Info("message", "goroutine", id, "index", j)
			}
		}(i)
	}
	wg.Wait()

	lines := readLines(t, path)
	if len(lines) != goroutines*messages {
		t.Errorf("got %d lines, want %d", len(lines), goroutines*messages)
	}
	// Каждая строка должна оставаться целой.
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("the record is not valid JSON: %v", err)
		}
	}
}

func TestParseLevel(t *testing.T) {
	cases := map[string]Level{
		"debug":   LevelDebug,
		"info":    LevelInfo,
		"warn":    LevelWarn,
		"warning": LevelWarn,
		"error":   LevelError,
		"ERROR":   LevelError,
	}
	for name, want := range cases {
		got, err := ParseLevel(name)
		if err != nil {
			t.Errorf("ParseLevel(%q): %v", name, err)
			continue
		}
		if got != want {
			t.Errorf("ParseLevel(%q) = %v, want %v", name, got, want)
		}
	}
	if _, err := ParseLevel("nosuchlevel"); err == nil {
		t.Error("expected an error for an unknown level")
	}
}

func TestParseFormat(t *testing.T) {
	if got, err := ParseFormat("json"); err != nil || got != FormatJSON {
		t.Errorf("ParseFormat(json) = %v, %v", got, err)
	}
	if got, err := ParseFormat("text"); err != nil || got != FormatText {
		t.Errorf("ParseFormat(text) = %v, %v", got, err)
	}
	if _, err := ParseFormat("nosuchformat"); err == nil {
		t.Error("expected an error for an unknown format")
	}
}

func TestCloseFlushes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	logger, err := New(Options{
		Level:      LevelInfo,
		File:       path,
		FileFormat: FormatJSON,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	logger.Info("message")
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Errorf("got %d lines, want 1", len(lines))
	}
}

// readDirEventually возвращает содержимое каталога, дожидаясь его
// стабилизации.
//
// Удаление старых файлов журнала выполняется в фоне, поэтому сразу после
// записи каталог может содержать больше файлов, чем ожидается. Функция
// ждёт, пока число файлов перестанет меняться.
func readDirEventually(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	var entries []os.DirEntry
	deadline := time.Now().Add(5 * time.Second)
	for {
		current, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(current) == len(entries) {
			return current
		}
		entries = current
		if time.Now().After(deadline) {
			return current
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// names возвращает имена файлов каталога.
func names(entries []os.DirEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
