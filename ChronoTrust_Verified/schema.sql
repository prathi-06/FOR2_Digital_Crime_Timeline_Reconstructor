-- ChronoTrust v1 Frozen Database Schema

CREATE TABLE IF NOT EXISTS sources (
    source_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    file_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    tz TEXT,
    granularity_s REAL,
    sequence_trusted INTEGER NOT NULL CHECK (sequence_trusted IN (0, 1)),
    clock_state TEXT NOT NULL CHECK (clock_state IN (
        'segmented',
        'unknown_clock_state',
        'single_offset',
        'reference_clock'
    ))
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    file_name TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    raw_text TEXT NOT NULL,
    raw_timestamp TEXT,
    sequence_value INTEGER,
    local_time_naive TEXT,
    normalized_utc TEXT,
    earliest_utc TEXT,
    latest_utc TEXT,
    best_utc TEXT,
    time_basis TEXT NOT NULL CHECK (time_basis IN (
        'explicit',
        'corrected',
        'bounded',
        'unknown'
    )),
    segment_id TEXT,
    clock_status TEXT NOT NULL CHECK (clock_status IN (
        'anchor_verified',
        'corroborated',
        'single_source',
        'conflicting',
        'unknown_clock_period'
    )),
    message TEXT NOT NULL,
    entities_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_intervals (
    event_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (stage IN ('normalized', 'final')),
    earliest_utc TEXT NOT NULL,
    latest_utc TEXT NOT NULL,
    segment_id TEXT,
    PRIMARY KEY (event_id, candidate_id, stage)
);

CREATE TABLE IF NOT EXISTS anchors (
    anchor_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    local_time_naive TEXT,
    trusted_utc TEXT NOT NULL,
    skew_s REAL,
    validated INTEGER NOT NULL CHECK (validated IN (0, 1)),
    field_used TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clock_segments (
    segment_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    start_seq INTEGER,
    end_seq INTEGER,
    offset_s REAL,
    method TEXT NOT NULL CHECK (method IN (
        'time_change_event',
        'anchor_change',
        'seq_ts_disagreement',
        'reference_clock',
        'global_offset'
    )),
    boundary_uncertain INTEGER NOT NULL CHECK (boundary_uncertain IN (0, 1)),
    evidence_text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flags (
    flag_id TEXT PRIMARY KEY,
    flag_type TEXT NOT NULL CHECK (flag_type IN (
        'time_change_event',
        'sequence_inversion',
        'order_cycle',
        'impossible_order',
        'timezone_mismatch'
    )),
    explanation TEXT NOT NULL,
    event_ids_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS edges (
    src_event TEXT NOT NULL,
    dst_event TEXT NOT NULL,
    edge_type TEXT NOT NULL CHECK (edge_type IN ('order', 'association')),
    reason TEXT NOT NULL,
    PRIMARY KEY (src_event, dst_event, edge_type)
);

CREATE TABLE IF NOT EXISTS run_metrics (
    run_id TEXT PRIMARY KEY,
    event_count INTEGER NOT NULL,
    elapsed_s REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_source_id ON events (source_id);
CREATE INDEX IF NOT EXISTS idx_event_intervals_event_stage ON event_intervals (event_id, stage);
CREATE INDEX IF NOT EXISTS idx_anchors_event_id ON anchors (event_id);
CREATE INDEX IF NOT EXISTS idx_clock_segments_source_id ON clock_segments (source_id);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges (src_event);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges (dst_event);
