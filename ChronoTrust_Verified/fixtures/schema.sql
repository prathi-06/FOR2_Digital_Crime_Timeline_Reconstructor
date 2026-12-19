CREATE TABLE sources(
    source_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    file_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    tz TEXT,
    granularity_s REAL,
    sequence_trusted INTEGER NOT NULL,
    clock_state TEXT NOT NULL
);
CREATE TABLE events(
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
    time_basis TEXT NOT NULL,
    segment_id TEXT,
    clock_status TEXT NOT NULL,
    message TEXT NOT NULL,
    entities_json TEXT NOT NULL
);
CREATE TABLE event_intervals(
    event_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    earliest_utc TEXT NOT NULL,
    latest_utc TEXT NOT NULL,
    segment_id TEXT,
    PRIMARY KEY(event_id, candidate_id, stage)
);
CREATE TABLE anchors(
    anchor_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    local_time_naive TEXT,
    trusted_utc TEXT NOT NULL,
    skew_s REAL,
    validated INTEGER NOT NULL,
    field_used TEXT NOT NULL
);
CREATE TABLE clock_segments(
    segment_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    start_seq INTEGER,
    end_seq INTEGER,
    offset_s REAL,
    method TEXT NOT NULL,
    boundary_uncertain INTEGER NOT NULL,
    evidence_text TEXT NOT NULL
);
CREATE TABLE flags(
    flag_id TEXT PRIMARY KEY,
    flag_type TEXT NOT NULL,
    explanation TEXT NOT NULL,
    event_ids_json TEXT NOT NULL
);
CREATE TABLE edges(
    src_event TEXT NOT NULL,
    dst_event TEXT NOT NULL,
    edge_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY(src_event, dst_event, edge_type)
);
CREATE TABLE run_metrics(
    run_id TEXT PRIMARY KEY,
    event_count INTEGER NOT NULL,
    elapsed_s REAL NOT NULL
);
