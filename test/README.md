# Tests

The maintained suite is intentionally kept at the `test/` top level because
the existing commands and discovery conventions use these paths directly.

```powershell
python -m unittest discover -s test -v
```

`legacy/` contains older manual scripts and repair utilities. They are kept
out of normal discovery and are not required by the current implementation.
