package logging

import (
	"os"
	"path/filepath"

	"gopkg.in/natefinch/lumberjack.v2"
)

// rotatingFile — файл журнала с ротацией по размеру.
//
// Ротация выполняется прикладной частью: при превышении предела размера
// текущий файл переименовывается, а вместо него создаётся новый. Старые
// файлы хранятся ограниченное количество дней и могут сжиматься.
type rotatingFile struct {
	// logger — средство ротации, пишущее в файл.
	logger *lumberjack.Logger
	// path — путь к основному файлу журнала.
	path string
}

// newRotatingFile открывает файл журнала с ротацией.
//
// Если каталога файла нет, он создаётся. Нулевые значения параметров
// ротации заменяются значениями по умолчанию.
func newRotatingFile(path string, rotation Rotation) (*rotatingFile, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}

	maxSize := rotation.MaxSizeMB
	if maxSize <= 0 {
		maxSize = 100
	}

	logger := &lumberjack.Logger{
		Filename:   path,
		MaxSize:    maxSize,
		MaxBackups: rotation.MaxBackups,
		MaxAge:     rotation.MaxAgeDays,
		Compress:   rotation.Compress,
	}

	// Файл создаётся сразу, чтобы о несуществующем пути или о запрете на
	// запись сообщалось при запуске, а не при первой записи.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}

	return &rotatingFile{logger: logger, path: path}, nil
}

// Write записывает данные в файл журнала.
func (f *rotatingFile) Write(p []byte) (int, error) {
	return f.logger.Write(p)
}

// Rotate принудительно ротирует файл журнала.
func (f *rotatingFile) Rotate() error {
	return f.logger.Rotate()
}

// Close закрывает файл журнала.
func (f *rotatingFile) Close() error {
	return f.logger.Close()
}

// Path возвращает путь к основному файлу журнала.
func (f *rotatingFile) Path() string {
	return f.path
}
