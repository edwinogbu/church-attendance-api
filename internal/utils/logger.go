package utils

import (
    "io"
    "log"
    "os"
    "path/filepath"
    "time"

    "gopkg.in/natefinch/lumberjack.v2"
)

type Logger struct {
    *log.Logger
    level  string
    output string
}

func NewLogger(cfg LoggingConfig) *Logger {
    var writer io.Writer

    if cfg.Output != "" {
        // Ensure log directory exists
        logDir := filepath.Dir(cfg.Output)
        if err := os.MkdirAll(logDir, 0755); err == nil {
            writer = &lumberjack.Logger{
                Filename:   cfg.Output,
                MaxSize:    100, // megabytes
                MaxBackups: 3,
                MaxAge:     28, // days
                Compress:   true,
            }
        }
    }

    if writer == nil {
        writer = os.Stdout
    }

    return &Logger{
        Logger: log.New(writer, "", log.Ldate|log.Ltime|log.Lshortfile),
        level:  cfg.Level,
        output: cfg.Output,
    }
}

func (l *Logger) Info(msg string, keysAndValues ...interface{}) {
    l.log("INFO", msg, keysAndValues...)
}

func (l *Logger) Error(msg string, keysAndValues ...interface{}) {
    l.log("ERROR", msg, keysAndValues...)
}

func (l *Logger) Warn(msg string, keysAndValues ...interface{}) {
    l.log("WARN", msg, keysAndValues...)
}

func (l *Logger) Debug(msg string, keysAndValues ...interface{}) {
    if l.level == "debug" {
        l.log("DEBUG", msg, keysAndValues...)
    }
}

func (l *Logger) Fatal(msg string, keysAndValues ...interface{}) {
    l.log("FATAL", msg, keysAndValues...)
    os.Exit(1)
}

func (l *Logger) log(level, msg string, keysAndValues ...interface{}) {
    timestamp := time.Now().Format("2006-01-02 15:04:05")
    l.Printf("[%s] %s: %s %v", timestamp, level, msg, keysAndValues)
}