import duckdb
from evtx import PyEvtxParser
from pathlib import Path

temp_file = "temp.ndjson"

init_table = """
        -- DROP TABLE IF EXISTS events;
        CREATE TABLE IF NOT EXISTS events (
                hash            VARCHAR        PRIMARY KEY,
                provider        VARCHAR        NOT NULL,
                event_id        UBIGINT        NOT NULL,
                timestamp       TIMESTAMP      NOT NULL,
                record_id       UBIGINT        NOT NULL,
                channel         VARCHAR        NOT NULL,
                computer        VARCHAR        NOT NULL,
                event_data      JSON           DEFAULT NULL,
                user_data       JSON           DEFAULT NULL
        );
"""

norm_logs = """
        CREATE OR REPLACE TEMP TABLE normalized_logs AS
        SELECT 
                Event->'System'->'Provider'->'#attributes'->>'Name' AS provider,
                (Event->'System'->>'EventID')::UBIGINT AS event_id,
                (Event->'System'->'TimeCreated'->'#attributes'->>'SystemTime')::TIMESTAMP AS timestamp,
                (Event->'System'->>'EventRecordID')::UBIGINT AS record_id,
                Event->'System'->>'Channel' AS channel,
                Event->'System'->>'Computer' AS computer,
                Event->>'EventData' AS event_data,
                Event->>'UserData' AS user_data
        FROM read_json(?, format = 'newline_delimited', auto_detect=false, columns={Event:'JSON'})
"""

insert_logs = """
        INSERT OR IGNORE INTO events BY NAME
        SELECT 
                sha256(CONCAT_WS('|', 
                        provider,
                        event_id::VARCHAR,
                        timestamp::VARCHAR,
                        record_id::VARCHAR,
                        channel,
                        computer,
                        COALESCE(event_data, user_data)
                )) AS hash,
                *
        FROM normalized_logs
        WHERE (event_data IS NULL) != (user_data IS NULL)
"""

get_count_in_temp = """
        SELECT COUNT(*), COUNT(*) FILTER(WHERE (event_data IS NULL) != (user_data IS NULL)) FROM normalized_logs
"""

get_count_in_siem = """
        SELECT COUNT(*) FROM events
"""

def parsing(log_name: str) -> None:
        parser = PyEvtxParser(log_name)
        with open(temp_file, "w", encoding="utf-8") as fd:
                for log in parser.records_json():
                        fd.write(log["data"] + "\n")


def normalize(logs_dir_path: str, database_path: str) -> list:
        files_processed = []
        meta_files = []

        # cycle through all folders
        with duckdb.connect(database_path) as con:
                con.execute(init_table)

                dir = Path(logs_dir_path)
                if dir.is_dir():
                        for file in dir.iterdir():
                                if file.is_file() and file.suffix == ".evtx":
                                        parsing(str(file))
                                        init_logs = (con.execute(get_count_in_siem).fetchone())[0]
                                        con.execute(norm_logs, [temp_file])
                                        treated_logs, valid_logs = (con.execute(get_count_in_temp).fetchone())
                                        con.execute(insert_logs)
                                        post_logs = (con.execute(get_count_in_siem).fetchone())[0]
                                        files_processed.append(file.name)

                                        ingested = post_logs -  init_logs
                                        invalid = treated_logs - valid_logs
                                        skipped = valid_logs - ingested 
                                        
                                        meta_files.append([invalid, skipped, ingested, treated_logs])
  
                        Path(temp_file).unlink(missing_ok=True)

                        return [files_processed, meta_files]                      
                else:
                        print("Not A Valid Dir")
                
        

if __name__ == "__main__":
        normalize("../evtx/siem_sample/", "../db/siem.duckdb")