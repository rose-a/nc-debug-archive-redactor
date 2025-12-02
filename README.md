# Nextcloud Debug Archive Redactor

A Python script that redacts sensitive data from Nextcloud desktop client debug archives, making them safe to share with developers for bug reports.

## Features

- **Preserves archive structure** - The redacted archive has the exact same structure as the original
- **Redacts file paths** - Replaces all file paths with SHA256 hashes (`[PATH:<hash>]`)
- **Redacts URLs** - Replaces server URLs with placeholders (`https://redacted-server-N.example`)
- **Redacts usernames** - Replaces usernames with placeholders (`[USER:N]`)
- **Creates lookup database** - Generates a SQLite database mapping original values to redacted values (keep this private!)
- **Processes all data sources**:
  - SQLite sync databases (`.sync_*.db`)
  - Configuration file (`nextcloud.cfg`)
  - Log files (plain text and gzipped)

## Requirements

- Python 3.8+
- No external dependencies (uses only Python standard library)

## Usage

Basic usage:
```bash
python redact_archive.py <input_archive.zip>
```

With custom output paths:
```bash
python redact_archive.py <input_archive.zip> --output <redacted.zip> --lookup <lookup.db>
```

### Options

| Option | Description |
|--------|-------------|
| `input` | Path to the input debug archive (ZIP file) |
| `--output`, `-o` | Path for the redacted output archive (default: `<input>_redacted.zip`) |
| `--lookup`, `-l` | Path for the lookup database (default: `<input>_lookup.db`) |

### Example

```bash
python redact_archive.py debug_archive.zip
```

This creates:
- `debug_archive_redacted.zip` - The redacted archive (safe to share)
- `debug_archive_lookup.db` - The lookup database (keep private!)

## What Gets Redacted

### In SQLite Databases
- `metadata.path` - All file paths in the sync database
- `selectivesync.path` - Selective sync paths
- Paths in `blacklist`, `conflicts`, `downloadinfo`, `uploadinfo`, `async_poll` tables

### In nextcloud.cfg
- `*\url` - Server URLs
- `*\dav_user` - DAV usernames
- `*\displayName` - Display names
- `*\webflow_user` - Webflow usernames
- `*\user` - User identifiers
- Usernames in `*\localPath` values (e.g., `C:/Users/username/...`)

### In Log Files
- All collected file paths
- All collected URLs
- All collected usernames

## Redaction Format

| Data Type | Original | Redacted |
|-----------|----------|----------|
| File Path | `/Documents/secret.txt` | `[PATH:a1b2c3d4e5f6...]` (64 char SHA256) |
| URL | `https://cloud.example.com` | `https://redacted-server-1.example` |
| Username | `john.doe` | `[USER:1]` |

## Lookup Database Schema

The lookup database contains three tables:

```sql
CREATE TABLE paths (
    id INTEGER PRIMARY KEY,
    original TEXT UNIQUE NOT NULL,
    redacted TEXT NOT NULL
);

CREATE TABLE urls (
    id INTEGER PRIMARY KEY,
    original TEXT UNIQUE NOT NULL,
    redacted TEXT NOT NULL
);

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    original TEXT UNIQUE NOT NULL,
    redacted TEXT NOT NULL
);
```

## Notes

- The script drops expression-based indices (like `metadata_parent`) from the sync databases because they use custom SQL functions (`parent_hash()`) not available in standalone SQLite. This doesn't affect the usefulness of the archive for debugging.
- Progress bars are displayed for long-running operations.
- On Windows, there may be a brief delay cleaning up temporary files due to file locking.

## License

MIT License - Feel free to use and modify as needed.

---

**Disclaimer**: This script was created with the assistance of [Cursor IDE](https://cursor.com/) and Claude AI.

