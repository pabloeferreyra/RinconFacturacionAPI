package config

import (
	"errors"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	defaultPepperDir = "/run/secrets"
	minPepperVersion = 1
	maxPepperVersion = 32767
)

type Config struct {
	HTTPAddr            string
	DatabaseURL         string
	LogLevel            slog.Level
	LogFormat           string
	PepperDir           string
	PepperActiveVersion uint16
}

func Load() (Config, error) {
	cfg := Config{
		HTTPAddr:    os.Getenv("HTTP_ADDR"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = ":8080"
	}
	_, port, err := net.SplitHostPort(cfg.HTTPAddr)
	if err != nil {
		return Config{}, errors.New("HTTP_ADDR must be a host:port address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return Config{}, errors.New("HTTP_ADDR must contain a valid port")
	}
	u, err := url.Parse(cfg.DatabaseURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() == "" || u.Path == "" || u.Path == "/" {
		return Config{}, errors.New("DATABASE_URL must be a PostgreSQL URL with a host and database")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return Config{}, errors.New("DATABASE_URL must contain a valid port")
		}
	}
	switch strings.ToUpper(strings.TrimSpace(os.Getenv("LOG_LEVEL"))) {
	case "", "INFO":
		cfg.LogLevel = slog.LevelInfo
	case "DEBUG":
		cfg.LogLevel = slog.LevelDebug
	case "WARN":
		cfg.LogLevel = slog.LevelWarn
	case "ERROR":
		cfg.LogLevel = slog.LevelError
	default:
		return Config{}, errors.New("LOG_LEVEL must be DEBUG, INFO, WARN, or ERROR")
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("LOG_FORMAT"))) {
	case "", "json":
		cfg.LogFormat = "json"
	case "text":
		cfg.LogFormat = "text"
	default:
		return Config{}, errors.New("LOG_FORMAT must be json or text")
	}
	cfg.PepperDir = os.Getenv("PEPPER_DIR")
	if cfg.PepperDir == "" {
		cfg.PepperDir = defaultPepperDir
	}
	activeVersion, err := parsePepperActiveVersion(os.Getenv("PEPPER_ACTIVE_VERSION"))
	if err != nil {
		return Config{}, err
	}
	cfg.PepperActiveVersion = activeVersion
	return cfg, nil
}

// parsePepperActiveVersion validates a decimal version without echoing the
// configuration value in the returned error. Only ASCII digits are accepted: no
// spaces, no signs and no leading zeros.
// NewLogger builds the shared structured logger for all commands.
func NewLogger(cfg Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

func parsePepperActiveVersion(raw string) (uint16, error) {
	invalid := errors.New("PEPPER_ACTIVE_VERSION must be a decimal integer between 1 and 32767")
	if raw == "" {
		return 0, errors.New("PEPPER_ACTIVE_VERSION is required")
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, invalid
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, invalid
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < minPepperVersion || n > maxPepperVersion {
		return 0, invalid
	}
	return uint16(n), nil
}
