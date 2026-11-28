// Команда hemwire — SOCKS-прокси-сервер.
//
// Сервер реализует версии 4, 4a и 5 протокола SOCKS с командами CONNECT,
// BIND и UDP ASSOCIATE. Настройки задаются текстовым файлом конфигурации.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"hemwire/internal/config"
	"hemwire/internal/logging"
	"hemwire/internal/server"
)

// version — версия сервера.
const version = "1.3.0"

// options — параметры командной строки сервера.
type options struct {
	// configPath — путь к файлу конфигурации.
	configPath string
	// pidFile — путь к файлу, в который записывается идентификатор
	// процесса.
	pidFile string
	// checkConfig заставляет сервер только проверить конфигурацию.
	checkConfig bool
	// showVersion заставляет сервер напечатать версию и завершиться.
	showVersion bool
	// debug включает отладочный вывод.
	debug bool
	// workers — число прослушивающих сокетов на каждый адрес.
	workers int
	// logLevel — уровень журналирования.
	logLevel string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "hemwire: %v\n", err)
		os.Exit(1)
	}
}

// run запускает сервер.
func run() error {
	var opts options

	flag.StringVar(&opts.configPath, "f", "/etc/hemwire/hemwire.yaml", "configuration file")
	flag.StringVar(&opts.pidFile, "p", "", "file to write the process id to")
	flag.BoolVar(&opts.checkConfig, "V", false, "check the configuration and exit")
	flag.BoolVar(&opts.showVersion, "v", false, "print the version and exit")
	flag.BoolVar(&opts.debug, "d", false, "enable the debug output")
	flag.IntVar(&opts.workers, "N", 0, "number of listening sockets per address")
	flag.StringVar(&opts.logLevel, "l", "", "log level (overrides the configuration)")
	flag.Parse()

	if opts.showVersion {
		fmt.Printf("hemwire %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return nil
	}

	// Конфигурация читается и проверяется прежде всего остального,
	// чтобы ошибка в ней была обнаружена как можно раньше.
	cfg, err := config.Parse(opts.configPath)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if opts.checkConfig {
		fmt.Printf("%s: configuration is valid\n", opts.configPath)
		fmt.Printf("%s\n", cfg)
		return nil
	}

	// Регистратор строится по параметрам конфигурации: путь к файлу
	// журнала, формат вывода и параметры ротации.
	logger, err := newLogger(cfg.Log, opts)
	if err != nil {
		return err
	}
	defer logger.Close()

	// Учётные данные конфигурации читаются заранее, чтобы отсутствующий
	// файл был обнаружен до запуска сервера.
	if len(cfg.PasswordFiles) > 0 {
		if err := checkPasswordFiles(cfg); err != nil {
			return err
		}
	}

	if err := writePidFile(opts.pidFile); err != nil {
		return err
	}
	if opts.pidFile != "" {
		defer os.Remove(opts.pidFile)
	}

	workers := opts.workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}

	srv, err := server.New(server.Options{
		Config:  cfg,
		Logger:  logger,
		Workers: workers,
	})
	if err != nil {
		return err
	}

	// Привилегии сбрасываются после создания сокетов, чтобы сервер мог
	// занять привилегированный порт.
	if err := dropPrivileges(cfg.UserUnprivileged); err != nil {
		logger.Error("failed to drop the privileges", "error", err.Error())
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP,
		syscall.SIGUSR1, syscall.SIGUSR2)

	// Сервер работает в фоне.
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx)
	}()

	logger.Info("hemwire started", "version", version, "config", cfg.Path,
		"workers", workers, "log_file", cfg.Log.File)

	for {
		select {
		case sig := <-signals:
			switch sig {
			case syscall.SIGHUP:
				logger.Info("reloading the configuration")
				newCfg, err := config.Parse(opts.configPath)
				if err != nil {
					logger.Error("failed to reload the configuration", "error", err.Error())
					continue
				}
				if err := srv.Reload(newCfg); err != nil {
					logger.Error("failed to apply the configuration", "error", err.Error())
					continue
				}
				// Уровень журналирования применяется сразу, без
				// перезапуска сервера. Он меняется до записи
				// сообщения, чтобы сообщение соответствовало
				// новому уровню.
				logger.SetLevel(logLevelOf(newCfg.Log, opts))
				logger.Info("configuration reloaded", "path", newCfg.Path)
			case syscall.SIGUSR1:
				logger.Info("statistics", "counters", srv.Stats().Snapshot().String())
			case syscall.SIGUSR2:
				// Принудительная ротация файла журнала: сигнал
				// используется внешними скриптами обслуживания.
				if err := logger.Rotate(); err != nil {
					logger.Error("failed to rotate the log file", "error", err.Error())
					continue
				}
				logger.Info("log file rotated", "file", cfg.Log.File)
			case syscall.SIGINT, syscall.SIGTERM:
				logger.Info("shutting down")
				cancel()
				_ = srv.Close()
				<-serveErr
				return nil
			}
		case err := <-serveErr:
			if err != nil {
				return err
			}
			return nil
		}
	}
}

// checkPasswordFiles проверяет, что файлы с учётными данными конфигурации
// доступны для чтения.
func checkPasswordFiles(cfg *config.Config) error {
	for _, path := range cfg.PasswordFiles {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("credential file %s: %w", path, err)
		}
	}
	return nil
}

// writePidFile записывает идентификатор процесса в указанный файл.
func writePidFile(path string) error {
	if path == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(fmt.Sprint(os.Getpid())), 0o644)
}

// newLogger создаёт регистратор по параметрам конфигурации.
//
// Параметры командной строки имеют приоритет над конфигурацией: ключ -d
// понижает уровень до отладочного, а ключ -l задаёт уровень явно.
func newLogger(cfg config.LogConfig, opts options) (*logging.Logger, error) {
	level := logLevelOf(cfg, opts)

	fileFormat, err := logging.ParseFormat(cfg.Format)
	if err != nil {
		return nil, fmt.Errorf("log.format: %w", err)
	}
	consoleFormat, err := logging.ParseFormat(cfg.ConsoleFormat)
	if err != nil {
		return nil, fmt.Errorf("log.console_format: %w", err)
	}

	return logging.New(logging.Options{
		Level:         level,
		File:          cfg.File,
		FileFormat:    fileFormat,
		Console:       cfg.Console,
		ConsoleFormat: consoleFormat,
		Rotation: logging.Rotation{
			MaxSizeMB:  cfg.Rotation.MaxSizeMB,
			MaxBackups: cfg.Rotation.MaxBackups,
			MaxAgeDays: cfg.Rotation.MaxAgeDays,
			Compress:   cfg.Rotation.Compress,
		},
	})
}

// logLevelOf возвращает уровень журналирования с учётом командной строки.
func logLevelOf(cfg config.LogConfig, opts options) logging.Level {
	if opts.debug {
		return logging.LevelDebug
	}
	// Ключ командной строки имеет приоритет над конфигурацией, но
	// пустое значение означает, что уровень берётся из конфигурации.
	if opts.logLevel != "" {
		if level, err := logging.ParseLevel(opts.logLevel); err == nil {
			return level
		}
	}
	if level, err := logging.ParseLevel(cfg.Level); err == nil {
		return level
	}
	return logging.LevelInfo
}
