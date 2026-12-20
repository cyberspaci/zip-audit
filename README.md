# zip-audit

A dependency-free Python command-line checker for ZIP archives. It reviews member paths and metadata, looks for common path-traversal and cross-platform filename collisions, and streams CRC checks without extracting files.

## Requirements

- Python 3.10 or newer
- Python standard library only; no installation or network access

## Use

```sh
python3 zip_audit.py downloads.zip
python3 zip_audit.py backup.zip --max-member-size 104857600 --max-total-size 536870912
```

Exit status is `0` when the checks found no issues, `1` when one or more issues were found, and `2` when the archive could not be inspected or command-line arguments were invalid. A report names the archive members that need attention; avoid sharing terminal output if those names are private.

## Checks and limits

The checker flags absolute paths, parent/dot path components, ambiguous backslashes, duplicate names and case-folding collisions, symbolic links and special filesystem objects, encrypted entries, unusually large declared members, and high compression ratios. For eligible files it reads decompressed data in bounded chunks so Python's ZIP reader can verify CRCs; it never extracts or writes archive members.

Defaults are 512 MiB maximum per file, 2 GiB maximum total uncompressed size, and a 200:1 maximum compression ratio. Set stricter limits for untrusted archives. If a member exceeds a configured size limit, its contents are not streamed for a CRC check. Unsupported compression and corrupt data are reported as issues.

This is a precautionary archive check, not a malware scanner or a guarantee that extraction is safe. ZIP metadata can be misleading, and CRC checks do not establish that files are trustworthy. Review flagged archives and use a current, isolated extraction environment; do not treat a clean report as proof of safety.

## Tests

Run the offline test suite:

```sh
python3 -m unittest discover -s tests -v
```

Tests create temporary archives and do not extract them.
