package database

import (
    "context"
    "fmt"
    "log"
    "time"

    "github.com/jackc/pgx/v5/pgxpool"
    "github.com/jackc/pgx/v5/stdlib"
    "github.com/jmoiron/sqlx"
    _ "github.com/lib/pq"
    "your-project/config"
)

type DB struct {
    *sqlx.DB
    config *config.DatabaseConfig
}

func NewPostgresConnection(cfg *config.DatabaseConfig) (*DB, error) {
    dsn := fmt.Sprintf(
        "host=%s port=%s user=%s password=%s dbname=%s sslmode=%s pool_max_conns=%d pool_max_conn_lifetime=%s",
        cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.DBName, cfg.SSLMode,
        cfg.MaxConnections, cfg.ConnMaxLifetime,
    )

    poolConfig, err := pgxpool.ParseConfig(dsn)
    if err != nil {
        return nil, fmt.Errorf("failed to parse pool config: %w", err)
    }

    // Additional pool configuration
    poolConfig.MaxConns = int32(cfg.MaxConnections)
    poolConfig.MinConns = int32(cfg.MaxIdleConns)
    poolConfig.MaxConnLifetime = cfg.ConnMaxLifetime
    poolConfig.HealthCheckPeriod = 1 * time.Minute

    // Configure connection pool
    poolConfig.ConnConfig.ConnectTimeout = 5 * time.Second

    // Create connection pool
    pool, err := pgxpool.NewWithConfig(context.Background(), poolConfig)
    if err != nil {
        return nil, fmt.Errorf("failed to create connection pool: %w", err)
    }

    // Test connection
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()

    if err := pool.Ping(ctx); err != nil {
        return nil, fmt.Errorf("failed to ping database: %w", err)
    }

    // Convert to sqlx DB
    sqlxDB := sqlx.NewDb(stdlib.OpenDBFromPool(pool), "pgx")
    
    // Configure connection pool settings
    sqlxDB.SetMaxOpenConns(cfg.MaxConnections)
    sqlxDB.SetMaxIdleConns(cfg.MaxIdleConns)
    sqlxDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)

    log.Println("Successfully connected to database")
    
    return &DB{DB: sqlxDB, config: cfg}, nil
}

func (db *DB) Close() error {
    if db.DB != nil {
        return db.DB.Close()
    }
    return nil
}

// Health check
func (db *DB) Health() map[string]string {
    ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
    defer cancel()

    stats := make(map[string]string)

    // Ping the database
    err := db.PingContext(ctx)
    if err != nil {
        stats["status"] = "down"
        stats["error"] = fmt.Sprintf("db down: %v", err)
        return stats
    }

    stats["status"] = "up"
    stats["message"] = "It's healthy"

    // Get database stats
    dbStats := db.Stats()
    stats["open_connections"] = fmt.Sprintf("%d", dbStats.OpenConnections)
    stats["in_use"] = fmt.Sprintf("%d", dbStats.InUse)
    stats["idle"] = fmt.Sprintf("%d", dbStats.Idle)
    stats["wait_count"] = fmt.Sprintf("%d", dbStats.WaitCount)
    stats["wait_duration"] = dbStats.WaitDuration.String()
    stats["max_idle_closed"] = fmt.Sprintf("%d", dbStats.MaxIdleClosed)
    stats["max_lifetime_closed"] = fmt.Sprintf("%d", dbStats.MaxLifetimeClosed)

    return stats
}