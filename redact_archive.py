#!/usr/bin/env python3
"""
Nextcloud Debug Archive Redactor

Redacts sensitive data (file paths, URLs, usernames) from Nextcloud desktop client
debug archives while maintaining structure and creating a lookup database for reference.
"""

import argparse
import gzip
import hashlib
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor, wait, FIRST_COMPLETED
from pathlib import Path
from typing import Dict, List, Tuple


def print_progress(current: int, total: int, prefix: str = "", width: int = 40):
    """Print a progress bar to stdout."""
    if total == 0:
        return
    percent = current / total
    filled = int(width * percent)
    bar = "█" * filled + "░" * (width - filled)
    sys.stdout.write(f"\r    {prefix}[{bar}] {current:,}/{total:,} ({percent*100:.1f}%)")
    sys.stdout.flush()
    if current >= total:
        print()  # Newline when complete


def _process_log_file_worker(
    log_path_str: str,
    sorted_paths: List[Tuple[str, str]],
    urls: Dict[str, str],
    users: Dict[str, str],
) -> str:
    """
    Worker function for parallel log processing.
    
    Must be at module level to be picklable for ProcessPoolExecutor.
    Uses hybrid processing: full-content for small files, chunked for large files.
    
    Args:
        log_path_str: Path to the log file
        sorted_paths: Pre-sorted list of (original, redacted) tuples, longest first
        urls: Dict of URL mappings (small, always applied)
        users: Dict of user mappings (small, always applied)
    
    Returns the log path string on success for progress tracking.
    """
    log_path = Path(log_path_str)
    is_gzipped = log_path.suffix == ".gz"
    
    # Check file size to determine processing strategy
    # Threshold: 20KB (for gzip, this roughly corresponds to ~200KB uncompressed)
    SMALL_FILE_THRESHOLD = 20 * 1024  # 20KB
    file_size = log_path.stat().st_size

    try:
        # Read entire file content
        if is_gzipped:
            with gzip.open(log_path, "rt", encoding="utf-8", errors="replace") as f:
                content = f.read()
        else:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()

        # Always apply URL replacements to full content (cheap, ~2 patterns)
        for original, redacted in urls.items():
            if original and original in content:
                content = content.replace(original, redacted)
        
        # Always apply user replacements to full content (cheap, ~2 patterns)
        for original, redacted in users.items():
            if original and len(original) > 2 and original in content:
                content = content.replace(original, redacted)
        
        # For path replacements, use hybrid strategy based on file size
        if file_size < SMALL_FILE_THRESHOLD:
            # Small file: apply all path replacements to full content
            for original, redacted in sorted_paths:
                if original and original in content:
                    content = content.replace(original, redacted)
        else:
            # Large file: process in chunks with early-skip optimization
            content = _process_paths_chunked(content, sorted_paths)

        # Write back
        if is_gzipped:
            with gzip.open(log_path, "wt", encoding="utf-8") as f:
                f.write(content)
        else:
            with open(log_path, "w", encoding="utf-8") as f:
                f.write(content)

        return log_path_str

    except Exception as e:
        # Return error info as string - exceptions may not pickle well
        return f"ERROR:{log_path.name}:{e}"


def _process_paths_chunked(
    content: str,
    sorted_paths: List[Tuple[str, str]],
    chunk_size: int = 5000,
) -> str:
    """
    Process path replacements in chunks for large files.
    
    Splits content into chunks of ~5000 lines, skips chunks that don't
    contain path separators (/ or \\) to avoid 357k+ replacement checks.
    """
    lines = content.split('\n')
    total_lines = len(lines)
    processed_chunks = []
    
    for i in range(0, total_lines, chunk_size):
        chunk_lines = lines[i:i + chunk_size]
        chunk = '\n'.join(chunk_lines)
        
        # Early-skip: only apply path replacements if chunk contains path separators
        if '/' in chunk or '\\' in chunk:
            for original, redacted in sorted_paths:
                if original and original in chunk:
                    chunk = chunk.replace(original, redacted)
        
        processed_chunks.append(chunk)
    
    return '\n'.join(processed_chunks)


class LookupDatabase:
    """Manages the lookup database for storing original-to-redacted mappings."""

    BATCH_SIZE = 5000  # Commit every N inserts

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self._create_tables()
        self._url_counter = 0
        self._user_counter = 0
        self._path_cache: Dict[str, str] = {}
        self._url_cache: Dict[str, str] = {}
        self._hostname_cache: Dict[str, str] = {}  # Maps bare hostnames to redacted forms
        self._user_cache: Dict[str, str] = {}
        self._pending_inserts = 0

    def _create_tables(self):
        """Create the lookup tables."""
        cursor = self.conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS paths (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original TEXT UNIQUE NOT NULL,
                redacted TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original TEXT UNIQUE NOT NULL,
                redacted TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original TEXT UNIQUE NOT NULL,
                redacted TEXT NOT NULL
            )
        """)
        self.conn.commit()

    def _maybe_commit(self):
        """Commit if we've reached the batch size threshold."""
        self._pending_inserts += 1
        if self._pending_inserts >= self.BATCH_SIZE:
            self.conn.commit()
            self._pending_inserts = 0

    def flush(self):
        """Commit any pending changes."""
        if self._pending_inserts > 0:
            self.conn.commit()
            self._pending_inserts = 0

    def add_path(self, original: str) -> str:
        """Add a path and return its redacted form."""
        if not original or original.strip() == "":
            return original

        # Normalize path separators for consistent hashing
        normalized = original.replace("\\", "/")

        if normalized in self._path_cache:
            return self._path_cache[normalized]

        # Generate truncated SHA256 hash (8 chars = ~4.3 billion unique values)
        # This keeps redacted paths short to avoid archive size bloat
        hash_value = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:8]
        redacted = f"[PATH:{hash_value}]"

        try:
            cursor = self.conn.cursor()
            cursor.execute(
                "INSERT INTO paths (original, redacted) VALUES (?, ?)",
                (original, redacted),
            )
            self._maybe_commit()
        except sqlite3.IntegrityError:
            # Already exists, fetch the existing redacted value
            cursor = self.conn.cursor()
            cursor.execute("SELECT redacted FROM paths WHERE original = ?", (original,))
            result = cursor.fetchone()
            if result:
                redacted = result[0]

        self._path_cache[normalized] = redacted
        self._path_cache[original] = redacted
        return redacted

    def add_url(self, original: str) -> str:
        """Add a URL and return its redacted form.
        
        Also extracts and caches the bare hostname for matching in paths
        (e.g., localPath=C:/Users/user/nextcloud.example.com/).
        """
        if not original or original.strip() == "":
            return original

        if original in self._url_cache:
            return self._url_cache[original]

        cursor = self.conn.cursor()
        cursor.execute("SELECT redacted FROM urls WHERE original = ?", (original,))
        result = cursor.fetchone()

        if result:
            redacted = result[0]
        else:
            self._url_counter += 1
            redacted = f"https://redacted-server-{self._url_counter}.example"
            cursor.execute(
                "INSERT INTO urls (original, redacted) VALUES (?, ?)",
                (original, redacted),
            )
            self._maybe_commit()

        self._url_cache[original] = redacted
        
        # Also cache the bare hostname for path matching
        # Extract hostname from URL like "https://nextcloud.example.com" or "https://nextcloud.example.com/path"
        hostname_match = re.match(r"https?://([^/:]+)", original)
        if hostname_match:
            hostname = hostname_match.group(1)
            # Extract redacted hostname from redacted URL
            redacted_hostname_match = re.match(r"https?://([^/:]+)", redacted)
            if redacted_hostname_match:
                redacted_hostname = redacted_hostname_match.group(1)
                self._hostname_cache[hostname] = redacted_hostname
        
        return redacted
    
    def get_hostname_mappings(self) -> Dict[str, str]:
        """Return hostname mappings for path replacement."""
        return self._hostname_cache.copy()

    def add_user(self, original: str) -> str:
        """Add a username and return its redacted form."""
        if not original or original.strip() == "":
            return original

        # Skip @Invalid() placeholder
        if original == "@Invalid()":
            return original

        if original in self._user_cache:
            return self._user_cache[original]

        cursor = self.conn.cursor()
        cursor.execute("SELECT redacted FROM users WHERE original = ?", (original,))
        result = cursor.fetchone()

        if result:
            redacted = result[0]
        else:
            self._user_counter += 1
            redacted = f"[USER:{self._user_counter}]"
            cursor.execute(
                "INSERT INTO users (original, redacted) VALUES (?, ?)",
                (original, redacted),
            )
            self._maybe_commit()

        self._user_cache[original] = redacted
        return redacted

    def get_all_mappings(self) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
        """Return all mappings for replacement operations."""
        # Flush pending inserts before reading
        self.flush()
        
        cursor = self.conn.cursor()

        # Load paths
        cursor.execute("SELECT original, redacted FROM paths")
        paths = {row[0]: row[1] for row in cursor.fetchall()}
        # Also add normalized versions
        for orig, redacted in list(paths.items()):
            paths[orig.replace("\\", "/")] = redacted
            paths[orig.replace("/", "\\")] = redacted

        # Load URLs
        cursor.execute("SELECT original, redacted FROM urls")
        urls = {row[0]: row[1] for row in cursor.fetchall()}
        # Also include bare hostname mappings (for paths and logs that reference servers without protocol)
        urls.update(self._hostname_cache)

        # Load users
        cursor.execute("SELECT original, redacted FROM users")
        users = {row[0]: row[1] for row in cursor.fetchall()}

        return paths, urls, users

    def close(self):
        """Flush pending changes and close the database connection."""
        self.flush()
        self.conn.close()


class ArchiveRedactor:
    """Main class for redacting Nextcloud debug archives."""

    def __init__(self, input_path: str, output_path: str, lookup_path: str):
        self.input_path = Path(input_path)
        self.output_path = Path(output_path)
        self.lookup_db = LookupDatabase(lookup_path)
        self.temp_dir = None

    def redact(self):
        """Main redaction process."""
        print(f"Redacting archive: {self.input_path}")
        print(f"Output will be saved to: {self.output_path}")

        # Create temporary directory for extraction
        self.temp_dir = tempfile.mkdtemp(prefix="nc_redact_")
        print(f"Working directory: {self.temp_dir}")

        try:
            # Step 1: Extract archive
            print("\n[1/5] Extracting archive...")
            self._extract_archive()

            # Step 2: Process config file first (to collect URLs and usernames)
            print("\n[2/5] Processing configuration file...")
            self._process_config()

            # Step 3: Process SQLite databases
            print("\n[3/5] Processing SQLite databases...")
            self._process_databases()

            # Step 4: Process log files
            print("\n[4/5] Processing log files...")
            self._process_logs()

            # Step 5: Repackage archive
            print("\n[5/5] Creating redacted archive...")
            self._create_archive()

            print(f"\nRedaction complete!")
            print(f"  Redacted archive: {self.output_path}")
            print(f"  Lookup database: {self.lookup_db.db_path}")

        finally:
            # Close lookup database first
            self.lookup_db.close()
            
            # Cleanup temp directory with retry for Windows file locking
            if self.temp_dir and os.path.exists(self.temp_dir):
                try:
                    shutil.rmtree(self.temp_dir)
                except PermissionError:
                    # On Windows, SQLite files may still be locked briefly
                    time.sleep(0.5)
                    try:
                        shutil.rmtree(self.temp_dir)
                    except PermissionError as e:
                        print(f"  Warning: Could not fully clean up temp directory: {e}")
                        print(f"  You may need to manually delete: {self.temp_dir}")

    def _extract_archive(self):
        """Extract the ZIP archive to temp directory."""
        with zipfile.ZipFile(self.input_path, "r") as zf:
            members = zf.namelist()
            total = len(members)
            for i, member in enumerate(members):
                zf.extract(member, self.temp_dir)
                if (i + 1) % 10 == 0 or i + 1 == total:
                    print_progress(i + 1, total, "extracting: ")
        print(f"  Extracted {total} items")

    def _process_config(self):
        """Process nextcloud.cfg file."""
        config_path = Path(self.temp_dir) / "nextcloud.cfg"
        if not config_path.exists():
            print("  No nextcloud.cfg found, skipping...")
            return

        with open(config_path, "r", encoding="utf-8") as f:
            content = f.read()

        lines = content.split("\n")
        new_lines = []

        # Patterns to match sensitive config keys
        url_pattern = re.compile(r"^(\d+\\url)=(.+)$")
        user_patterns = [
            re.compile(r"^(\d+\\dav_user)=(.+)$"),
            re.compile(r"^(\d+\\displayName)=(.+)$"),
            re.compile(r"^(\d+\\webflow_user)=(.+)$"),
            re.compile(r"^(\d+\\user)=(.+)$"),
        ]
        local_path_pattern = re.compile(
            r"^(\d+\\FoldersWithPlaceholders\\\d+\\localPath)=(.+)$"
        )

        for line in lines:
            new_line = line

            # Check for URL
            url_match = url_pattern.match(line)
            if url_match:
                key, value = url_match.groups()
                redacted = self.lookup_db.add_url(value)
                new_line = f"{key}={redacted}"
                new_lines.append(new_line)
                continue

            # Check for user fields
            matched = False
            for pattern in user_patterns:
                user_match = pattern.match(line)
                if user_match:
                    key, value = user_match.groups()
                    redacted = self.lookup_db.add_user(value)
                    new_line = f"{key}={redacted}"
                    matched = True
                    break
            if matched:
                new_lines.append(new_line)
                continue

            # Check for local path (extract and redact username + hostname)
            path_match = local_path_pattern.match(line)
            if path_match:
                key, value = path_match.groups()
                # Extract username from path like C:/Users/username/...
                username_match = re.search(r"[/\\]Users[/\\]([^/\\]+)[/\\]", value)
                if username_match:
                    username = username_match.group(1)
                    redacted_user = self.lookup_db.add_user(username)
                    value = value.replace(username, redacted_user)
                # Replace any known server hostnames in the path
                # (e.g., C:/Users/user/nextcloud.example.com/ -> C:/Users/[USER:1]/redacted-server-1.example/)
                for hostname, redacted_hostname in self.lookup_db.get_hostname_mappings().items():
                    if hostname in value:
                        value = value.replace(hostname, redacted_hostname)
                new_line = f"{key}={value}"
                new_lines.append(new_line)
                continue

            new_lines.append(new_line)

        with open(config_path, "w", encoding="utf-8") as f:
            f.write("\n".join(new_lines))

        print("  Configuration file processed")

    def _process_databases(self):
        """Process SQLite database files."""
        db_files = list(Path(self.temp_dir).glob("*.db"))
        print(f"  Found {len(db_files)} database file(s)")

        for db_path in db_files:
            print(f"  Processing: {db_path.name}")
            self._process_single_database(db_path)
        
        # Flush lookup database after all DB processing
        self.lookup_db.flush()

    def _process_single_database(self, db_path: Path):
        """Process a single SQLite database file."""
        conn = None
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()

            # Disable triggers and expression-based indices - Nextcloud uses custom SQL 
            # functions (like parent_hash) that aren't available in standalone SQLite.
            # Expression indices call these functions on UPDATE, so we must drop them.
            
            # Drop triggers
            cursor.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
            triggers = [row[0] for row in cursor.fetchall()]
            for trigger in triggers:
                try:
                    cursor.execute(f"DROP TRIGGER IF EXISTS [{trigger}]")
                except sqlite3.OperationalError as e:
                    print(f"    Warning: Could not drop trigger {trigger}: {e}")

            # Drop indices that use custom functions (expression indices)
            # These contain function calls like parent_hash() in their definitions
            cursor.execute("SELECT name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")
            indices = cursor.fetchall()
            # Known custom functions used by Nextcloud
            custom_functions = ["parent_hash"]
            for idx_name, idx_sql in indices:
                # Check if index definition contains any custom function calls
                if idx_sql:
                    idx_sql_lower = idx_sql.lower()
                    for func in custom_functions:
                        if f"{func}(" in idx_sql_lower:
                            try:
                                cursor.execute(f"DROP INDEX IF EXISTS [{idx_name}]")
                                print(f"    Dropped expression index: {idx_name}")
                            except sqlite3.OperationalError as e:
                                print(f"    Warning: Could not drop index {idx_name}: {e}")
                            break
            
            conn.commit()  # Commit the schema changes before data modifications

            # Get list of tables
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            # Process metadata table with batch commits for performance
            BATCH_SIZE = 5000
            if "metadata" in tables:
                cursor.execute("SELECT path FROM metadata WHERE path IS NOT NULL")
                paths = cursor.fetchall()
                total = len(paths)
                print(f"    Found {total:,} paths in metadata table")

                for i, (path,) in enumerate(paths):
                    if path:
                        redacted = self.lookup_db.add_path(path)
                        cursor.execute(
                            "UPDATE metadata SET path = ? WHERE path = ?", (redacted, path)
                        )
                    # Batch commit every BATCH_SIZE rows for performance
                    if (i + 1) % BATCH_SIZE == 0:
                        conn.commit()
                    if (i + 1) % 1000 == 0 or i + 1 == total:
                        print_progress(i + 1, total, "metadata: ")
                conn.commit()  # Commit remaining rows

            # Process selectivesync table with batch commits
            if "selectivesync" in tables:
                cursor.execute("SELECT path FROM selectivesync WHERE path IS NOT NULL")
                paths = cursor.fetchall()
                total = len(paths)
                if total > 0:
                    print(f"    Found {total:,} paths in selectivesync table")

                    for i, (path,) in enumerate(paths):
                        if path:
                            redacted = self.lookup_db.add_path(path)
                            cursor.execute(
                                "UPDATE selectivesync SET path = ? WHERE path = ?",
                                (redacted, path),
                            )
                        if (i + 1) % BATCH_SIZE == 0:
                            conn.commit()
                        if (i + 1) % 100 == 0 or i + 1 == total:
                            print_progress(i + 1, total, "selectivesync: ")
                    conn.commit()  # Commit remaining rows

            # Process other tables that might contain paths
            path_tables = {
                "blacklist": ["path"],
                "conflicts": ["path", "basePath"],
                "downloadinfo": ["path", "tmpfile"],
                "uploadinfo": ["path"],
                "async_poll": ["path", "pollpath"],
            }

            update_count = 0
            for table, columns in path_tables.items():
                if table in tables:
                    for column in columns:
                        try:
                            cursor.execute(
                                f"SELECT DISTINCT {column} FROM {table} WHERE {column} IS NOT NULL"
                            )
                            values = cursor.fetchall()
                            for (value,) in values:
                                if value:
                                    redacted = self.lookup_db.add_path(value)
                                    cursor.execute(
                                        f"UPDATE {table} SET {column} = ? WHERE {column} = ?",
                                        (redacted, value),
                                    )
                                    update_count += 1
                                    if update_count % BATCH_SIZE == 0:
                                        conn.commit()
                        except sqlite3.OperationalError:
                            # Column might not exist in this version
                            pass

            conn.commit()  # Final commit for any remaining updates
        finally:
            if conn:
                conn.close()

    def _process_logs(self):
        """Process all log files in parallel."""
        logs_dir = Path(self.temp_dir) / "logs"
        if not logs_dir.exists():
            print("  No logs directory found, skipping...")
            return

        # Get all mappings for replacement
        paths, urls, users = self.lookup_db.get_all_mappings()
        
        # Pre-sort paths by length (longest first) once here instead of in each worker
        # This avoids sorting 357k+ items repeatedly for each log file
        sorted_paths = sorted(paths.items(), key=lambda x: len(x[0]), reverse=True)
        print(f"  Prepared {len(sorted_paths):,} path patterns for replacement")

        # Collect all log files (plain text and gzipped)
        log_files = list(logs_dir.glob("*.log*")) + list(logs_dir.glob("*.gz"))
        # Remove duplicates (files matching both patterns)
        log_files = list(set(log_files))
        total = len(log_files)
        
        # Scale workers based on CPU count, but don't exceed file count
        max_workers = min(os.cpu_count() or 4, total) if total > 0 else 1
        print(f"  Found {total} log file(s), processing with {max_workers} workers")

        if total == 0:
            return

        # Process log files in parallel using module-level worker function
        # (local functions/closures can't be pickled for ProcessPoolExecutor)
        completed = 0
        with ProcessPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks - pass pre-sorted paths list instead of dict
            futures = [
                executor.submit(_process_log_file_worker, str(log_path), sorted_paths, urls, users)
                for log_path in log_files
            ]
            
            # Track progress with timeout-based polling for better feedback
            pending = set(futures)
            while pending:
                # Wait for completion or timeout (5 seconds)
                done, pending = wait(pending, timeout=5.0, return_when=FIRST_COMPLETED)
                
                # Process completed futures
                for future in done:
                    try:
                        result = future.result()
                        if result.startswith("ERROR:"):
                            # Parse error result: "ERROR:filename:message"
                            parts = result.split(":", 2)
                            if len(parts) >= 3:
                                print(f"\n    Warning: Could not process {parts[1]}: {parts[2]}")
                    except Exception as e:
                        print(f"\n    Warning: Error in parallel processing: {e}")
                    completed += 1
                
                # Update progress (shows activity even when no files completed)
                print_progress(completed, total, "logs: ")
                if pending and not done:
                    # Timeout with no completions - show we're still working
                    print(f" (waiting on {len(pending)} files...)", end="", flush=True)

    def _create_archive(self):
        """Create the redacted ZIP archive."""
        temp_path = Path(self.temp_dir)
        files_to_add = [f for f in temp_path.rglob("*") if f.is_file()]
        total = len(files_to_add)
        
        with zipfile.ZipFile(self.output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for i, file_path in enumerate(files_to_add):
                arcname = file_path.relative_to(temp_path)
                zf.write(file_path, arcname)
                if (i + 1) % 10 == 0 or i + 1 == total:
                    print_progress(i + 1, total, "archiving: ")

        print(f"  Created archive with {total} items")


def main():
    parser = argparse.ArgumentParser(
        description="Redact sensitive data from Nextcloud debug archives",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python redact_archive.py debug_archive.zip
  python redact_archive.py debug_archive.zip --output redacted.zip
  python redact_archive.py debug_archive.zip --lookup my_lookup.db
        """,
    )

    parser.add_argument("input", help="Path to the input debug archive (ZIP file)")

    parser.add_argument(
        "--output",
        "-o",
        help="Path for the redacted output archive (default: <input>_redacted.zip)",
    )

    parser.add_argument(
        "--lookup",
        "-l",
        help="Path for the lookup database (default: <input>_lookup.db)",
    )

    args = parser.parse_args()

    # Validate input file
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}")
        return 1

    if not zipfile.is_zipfile(input_path):
        print(f"Error: Input file is not a valid ZIP archive: {input_path}")
        return 1

    # Set default output paths
    if args.output:
        output_path = args.output
    else:
        output_path = input_path.with_name(f"{input_path.stem}_redacted.zip")

    if args.lookup:
        lookup_path = args.lookup
    else:
        lookup_path = input_path.with_name(f"{input_path.stem}_lookup.db")

    # Run redaction
    redactor = ArchiveRedactor(str(input_path), str(output_path), str(lookup_path))
    redactor.redact()

    return 0


if __name__ == "__main__":
    exit(main())

