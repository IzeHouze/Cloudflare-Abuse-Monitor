CREATE TABLE SecurityEvents (
            EventID          INTEGER PRIMARY KEY,
            RayID            TEXT NOT NULL,
            EventDateTime    TEXT NOT NULL,
            ClientIP         TEXT NOT NULL,
            ClientASN        INTEGER,
            ClientCountry    TEXT,
            RequestHost      TEXT,
            RequestMethod    TEXT,
            RequestPath      TEXT,
            Action           TEXT,
            Source           TEXT,
            RuleID           TEXT,
            UserAgent        TEXT,
            CollectedDateTime TEXT NOT NULL,
            RawJSON          TEXT NOT NULL, Classification TEXT, Severity TEXT, ThreatScore INTEGER, ClassifiedDateTime TEXT,
            UNIQUE (RayID, Action, Source, RuleID)
        );
CREATE INDEX IX_Events_ClientIP
            ON SecurityEvents (ClientIP);
CREATE INDEX IX_Events_DateTime
            ON SecurityEvents (EventDateTime);
CREATE INDEX IX_Events_IP_DateTime
            ON SecurityEvents (ClientIP, EventDateTime);
CREATE TABLE IPRegistry (
            ClientIP           TEXT PRIMARY KEY,
            NetworkName        TEXT,
            StartAddress       TEXT,
            EndAddress         TEXT,
            RegistryHandle     TEXT,
            AbuseContacts      TEXT,
            ContactStatus      TEXT,
            ReportingMethod    TEXT,
            ReportingURL       TEXT,
            LastLookupDateTime TEXT,
            RawJSON            TEXT
        );
CREATE TABLE AbuseReports (
            ReportID          INTEGER PRIMARY KEY,
            ClientIP          TEXT NOT NULL,
            FirstObserved     TEXT NOT NULL,
            LastObserved      TEXT NOT NULL,
            EventCount        INTEGER NOT NULL,
            DistinctPathCount INTEGER,
            Classification    TEXT,
            Recipient         TEXT,
            ReportStatus      TEXT NOT NULL DEFAULT 'Pending',
            ReportBody        TEXT,
            CreatedDateTime   TEXT NOT NULL,
            SentDateTime      TEXT,
            ErrorMessage      TEXT
        , ClientASN INTEGER, ProviderName TEXT, ReportingMethod TEXT, ReportingURL TEXT, ThreatScore INTEGER, EvidenceJSON TEXT, EvaluationReasons TEXT, ApprovedDateTime TEXT, SubmittedDateTime TEXT, ExternalReference TEXT);
CREATE INDEX IX_Reports_IP_DateTime
            ON AbuseReports (ClientIP, CreatedDateTime);
CREATE TABLE CollectionHistory (
            CollectionID      INTEGER PRIMARY KEY,
            StartDateTime     TEXT NOT NULL,
            EndDateTime       TEXT,
            QueryWindowStart  TEXT,
            QueryWindowEnd    TEXT,
            EventsReceived    INTEGER DEFAULT 0,
            EventsInserted    INTEGER DEFAULT 0,
            EventsDuplicated  INTEGER DEFAULT 0,
            Status            TEXT,
            ErrorMessage      TEXT
        );
CREATE INDEX IX_Events_Classification
ON SecurityEvents (Classification);
CREATE INDEX IX_Events_ThreatScore
ON SecurityEvents (ThreatScore);
CREATE INDEX IX_Reports_Status
    ON AbuseReports (ReportStatus);
CREATE UNIQUE INDEX UX_Reports_ActiveIP
    ON AbuseReports (ClientIP)
    WHERE ReportStatus IN ('Pending', 'Approved', 'Deferred');
