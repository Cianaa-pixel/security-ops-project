# Dataset: Splunk Boss of the SOC v2 (BOTS v2)

Source: https://github.com/splunk/botsv2 (the repo only holds the README and license; the data itself is hosted on S3).

| File | Size | Notes |
|---|---|---|
| botsv2_data_set.tgz | 16.4 GB | full dataset, pre-indexed for Splunk |
| botsv2_data_set_attack_only.tgz | 3.2 GB | attack-only subset, enough for this project |

Links and MD5 hashes are in the source README. **Do not commit the dataset to Git** (far above GitHub's file-size limits); it is in `.gitignore`.

## How it is used here
BOTS v2 is a Splunk index, not a CSV, so it needs one export step:

1. Install Splunk Enterprise (free trial), then unpack the dataset into `$SPLUNK_HOME/etc/apps` and restart Splunk (see the source README).
2. In Splunk search, run for example:
   `index=botsv2 sourcetype="stream:http" | table _time src_ip dest_ip site bytes_in bytes_out`
   and export the results as CSV. Other useful sourcetypes: `stream:dns`, `suricata`.
3. Convert the export to the ThreatLens log format:
   ```bash
   cd B4-CYBER-01/backend
   python scripts/convert_bots_export.py export.csv -o bots_logs.csv
   ```
   The script prints which input columns it mapped. `sample_data/bots_export_example.csv` shows the expected input shape.
4. Load the indicators, then the logs (API docs at http://localhost:8000/docs):
   - `POST /feeds/ingest?source=sample` (or `source=otx` with `OTX_API_KEY`)
   - `POST /feeds/custom` to add IoCs you find in BOTS data
   - `POST /logs/ingest` with body `{"csv": "<contents of bots_logs.csv>"}`

## Status
The bundled `firewall_sample.csv` is hand-made. The converter is tested only against the small hand-made example in `sample_data/`, not real BOTS v2 exports. Column names differ between sourcetypes, so check the mapping report it prints.
