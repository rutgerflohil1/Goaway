package share

import (
	"fmt"
	"io"
	"log"
	"os"
	"sync"
)

type LogLevel int

const (
	LOG_SILENT LogLevel = iota
	LOG_ERROR
	LOG_WARN
	LOG_INFO
	LOG_DEBUG
)

type Logger struct {
	mu     sync.Mutex
	level  LogLevel
	logger *log.Logger
	file   *os.File
	output io.Writer
}

var GlobalLogger *Logger

// InitLogger initializes the global logging system, setting the log level and output file
func InitLogger(levelStr string, logFile string) error {
	level := LOG_INFO
	switch levelStr {
	case "silent":
		level = LOG_SILENT
	case "error":
		level = LOG_ERROR
	case "warn":
		level = LOG_WARN
	case "info":
		level = LOG_INFO
	case "debug":
		level = LOG_DEBUG
	}

	var output io.Writer = os.Stdout
	var file *os.File

	if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("failed to open log file: %w", err)
		}
		if level != LOG_SILENT {
			output = io.MultiWriter(os.Stdout, f)
		} else {
			output = f
		}
		file = f
	}

	GlobalLogger = &Logger{
		level:  level,
		logger: log.New(output, "", log.LstdFlags),
		file:   file,
		output: output,
	}
	return nil
}

// CloseLogger closes the log file handle
func CloseLogger() {
	if GlobalLogger != nil && GlobalLogger.file != nil {
		GlobalLogger.file.Close()
	}
}

// Debug outputs a DEBUG level log
func Debug(format string, args ...interface{}) {
	if GlobalLogger != nil && GlobalLogger.level >= LOG_DEBUG {
		GlobalLogger.logger.Printf("[DEBUG] "+format, args...)
	}
}

// Info outputs an INFO level log
func Info(format string, args ...interface{}) {
	if GlobalLogger != nil && GlobalLogger.level >= LOG_INFO {
		GlobalLogger.logger.Printf("[INFO] "+format, args...)
	}
}

// Warn outputs a WARN level log
func Warn(format string, args ...interface{}) {
	if GlobalLogger != nil && GlobalLogger.level >= LOG_WARN {
		GlobalLogger.logger.Printf("[WARN] "+format, args...)
	}
}

// Error outputs an ERROR level log
func Error(format string, args ...interface{}) {
	if GlobalLogger != nil && GlobalLogger.level >= LOG_ERROR {
		GlobalLogger.logger.Printf("[ERROR] "+format, args...)
	}
}
