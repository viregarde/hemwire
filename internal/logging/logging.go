// Пакет logging реализует журналирование работы сервера.
//
// Журнал пишется через стандартный log/slog, поэтому записи имеют
// структурированный вид: сообщение и набор пар «ключ-значение». Формат
// вывода выбирается отдельно для консоли и для файла: консоль получает
// текст, удобный для чтения человеком, а файл — JSON, пригодный для
// обработки системами сбора журналов.
//
// Если задан файл журнала, он ротируется по размеру: при превышении
// предела текущий файл переименовывается, а вместо него создаётся новый.
// Старые файлы хранятся ограниченное количество и могут сжиматься.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
)

// Level — уровень журналирования.
type Level = slog.Level

// Уровни журналирования, используемые сервером.
const (
	// LevelDebug — журналирует всё.
	LevelDebug = slog.LevelDebug
	// LevelInfo — журналирует нормальную работу сервера.
	LevelInfo = slog.LevelInfo
	// LevelWarn — журналирует устранимые проблемы.
	LevelWarn = slog.LevelWarn
	// LevelError — журналирует ошибки.
	LevelError = slog.LevelError
)

// Format — формат вывода журнала.
type Format string

const (
	// FormatText — текстовый формат, удобный для чтения человеком.
	FormatText Format = "text"
	// FormatJSON — формат JSON, пригодный для машинной обработки.
	FormatJSON Format = "json"
)

// Rotation задаёт параметры ротации файла журнала по размеру.
type Rotation struct {
	// MaxSizeMB — предел размера файла в мегабайтах. При превышении
	// предела файл ротируется.
	MaxSizeMB int
	// MaxBackups — сколько старых файлов хранить. Ноль означает, что
	// хранятся все.
	MaxBackups int
	// MaxAgeDays — сколько дней хранить старые файлы. Ноль означает, что
	// срок хранения не ограничен.
	MaxAgeDays int
	// Compress — сжимать ли старые файлы.
	Compress bool
}

// Options — параметры журналирования.
type Options struct {
	// Level — минимальный уровень записываемых сообщений.
	Level Level
	// File — путь к файлу журнала. Пустое значение означает, что журнал
	// пишется только в консоль.
	File string
	// FileFormat — формат записей в файле.
	FileFormat Format
	// Console — писать ли журнал в стандартный поток ошибок. Если
	// задан файл, то по умолчанию журнал пишется только в файл.
	Console bool
	// ConsoleFormat — формат записей в консоли.
	ConsoleFormat Format
	// Rotation — параметры ротации файла журнала.
	Rotation Rotation
}

// Logger пишет журнал работы сервера.
//
// Logger безопасен для одновременного использования. Уровень журналирования
// можно менять на лету, не пересоздавая регистратор.
type Logger struct {
	// inner — регистратор slog, выполняющий запись.
	inner *slog.Logger
	// level — уровень журналирования; меняется атомарно.
	level *slog.LevelVar
	// rotate — средство ротации файла журнала, если файл задан.
	rotate *rotatingFile
	// mu защищает смену обработчика при перенастройке.
	mu sync.Mutex
}

// New создаёт регистратор по указанным параметрам.
//
// Если задан файл журнала, рядом с ним создаётся каталог, если его ещё нет.
// Ошибка открытия файла возвращается вызывающему коду.
func New(opts Options) (*Logger, error) {
	level := &slog.LevelVar{}
	level.Set(opts.Level)

	logger := &Logger{level: level}

	var writers []io.Writer
	var console io.Writer = os.Stderr

	if opts.File != "" {
		file, err := newRotatingFile(opts.File, opts.Rotation)
		if err != nil {
			return nil, err
		}
		logger.rotate = file
		writers = append(writers, file)
	}

	if opts.Console || opts.File == "" {
		writers = append(writers, console)
	}

	if len(writers) == 0 {
		writers = append(writers, console)
	}

	out := io.MultiWriter(writers...)
	logger.inner = slog.New(logger.handler(out, opts, level))

	return logger, nil
}

// NewDefault создаёт регистратор, пишущий в стандартный поток ошибок.
func NewDefault() *Logger {
	logger, err := New(Options{
		Level:         LevelInfo,
		ConsoleFormat: FormatText,
	})
	if err != nil {
		// Ошибка невозможна: поток ошибок всегда доступен.
		panic(err)
	}
	return logger
}

// NewDiscard создаёт регистратор, отбрасывающий все записи.
//
// Такой регистратор удобен в тестах и при запуске сервера без журнала.
func NewDiscard() *Logger {
	return &Logger{
		inner: slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{
			Level: slog.LevelError,
		})),
		level: &slog.LevelVar{},
	}
}

// handler создаёт обработчик slog для указанного потока.
//
// Формат выбирается отдельно для консоли и для файла, если файл задан;
// иначе используется единый формат для всего вывода.
func (l *Logger) handler(out io.Writer, opts Options, level *slog.LevelVar) slog.Handler {
	fileFormat := opts.FileFormat
	if fileFormat == "" {
		fileFormat = FormatJSON
	}
	consoleFormat := opts.ConsoleFormat
	if consoleFormat == "" {
		consoleFormat = FormatText
	}

	// Если вывод состоит только из одного потока, достаточно одного
	// обработчика.
	if l.rotate == nil || !opts.Console {
		format := fileFormat
		if l.rotate == nil {
			format = consoleFormat
		}
		return newHandler(out, format, level)
	}

	// При записи и в файл, и в консоль используются разные обработчики,
	// чтобы форматы не смешивались.
	return &multiHandler{
		file:    newHandler(l.rotate, fileFormat, level),
		console: newHandler(os.Stderr, consoleFormat, level),
	}
}

// newHandler создаёт обработчик slog заданного формата.
func newHandler(out io.Writer, format Format, level *slog.LevelVar) slog.Handler {
	opts := &slog.HandlerOptions{
		Level: level,
	}
	if format == FormatJSON {
		return slog.NewJSONHandler(out, opts)
	}
	return slog.NewTextHandler(out, opts)
}

// Slog возвращает встроенный регистратор slog.
//
// Он нужен там, где требуется передать регистратор в сторонний код,
// принимающий slog.Logger.
func (l *Logger) Slog() *slog.Logger {
	return l.inner
}

// SetLevel меняет уровень журналирования.
//
// Изменение применяется немедленно и не требует пересоздания регистратора.
func (l *Logger) SetLevel(level Level) {
	l.level.Set(level)
}

// Level возвращает текущий уровень журналирования.
func (l *Logger) Level() Level {
	return l.level.Level()
}

// Enabled сообщает, будет ли запись указанного уровня обработана.
// Позволяет не вычислять дорогие аргументы на отключённом уровне.
func (l *Logger) Enabled(level Level) bool {
	return l.inner.Enabled(context.Background(), level)
}

// Debug записывает сообщение на отладочном уровне.
func (l *Logger) Debug(msg string, args ...any) {
	l.inner.Debug(msg, args...)
}

// Info записывает сообщение на информационном уровне.
func (l *Logger) Info(msg string, args ...any) {
	l.inner.Info(msg, args...)
}

// Warn записывает сообщение на уровне предупреждения.
func (l *Logger) Warn(msg string, args ...any) {
	l.inner.Warn(msg, args...)
}

// Error записывает сообщение на уровне ошибки.
func (l *Logger) Error(msg string, args ...any) {
	l.inner.Error(msg, args...)
}

// Rotate принудительно ротирует файл журнала.
//
// Если файл журнала не задан, функция ничего не делает.
func (l *Logger) Rotate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rotate == nil {
		return nil
	}
	return l.rotate.Rotate()
}

// Close закрывает файл журнала.
//
// Функция вызывается при остановке сервера, чтобы не потерять последние
// записи и освободить файловый дескриптор.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rotate == nil {
		return nil
	}
	return l.rotate.Close()
}

// multiHandler пишет записи в два обработчика: в файл и в консоль.
//
// Обработчики используют разные форматы, поэтому запись в файл не
// смешивается с текстом для консоли.
type multiHandler struct {
	file    slog.Handler
	console slog.Handler
	attrs   []slog.Attr
	groups  []string
}

// Enabled сообщает, включён ли уровень в обоих обработчиках.
func (m *multiHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return m.file.Enabled(ctx, level) || m.console.Enabled(ctx, level)
}

// Handle обрабатывает запись.
func (m *multiHandler) Handle(ctx context.Context, record slog.Record) error {
	var firstErr error
	if m.file.Enabled(ctx, record.Level) {
		if err := m.file.Handle(ctx, record.Clone()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if m.console.Enabled(ctx, record.Level) {
		if err := m.console.Handle(ctx, record.Clone()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// WithAttrs возвращает обработчик с добавленными атрибутами.
func (m *multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &multiHandler{
		file:    m.file.WithAttrs(attrs),
		console: m.console.WithAttrs(attrs),
		attrs:   append(m.attrs, attrs...),
		groups:  m.groups,
	}
}

// WithGroup возвращает обработчик с добавленной группой.
func (m *multiHandler) WithGroup(name string) slog.Handler {
	return &multiHandler{
		file:    m.file.WithGroup(name),
		console: m.console.WithGroup(name),
		attrs:   m.attrs,
		groups:  append(m.groups, name),
	}
}

// ParseLevel разбирает название уровня журналирования.
func ParseLevel(name string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("unknown log level %q", name)
	}
}

// ParseFormat разбирает название формата вывода.
func ParseFormat(name string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "text":
		return FormatText, nil
	case "json":
		return FormatJSON, nil
	default:
		return "", fmt.Errorf("unknown log format %q", name)
	}
}

// FormatName возвращает название формата.
func (f Format) String() string {
	if f == FormatJSON {
		return "json"
	}
	return "text"
}
