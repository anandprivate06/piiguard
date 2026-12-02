---
name: Bug report
about: Something is detected wrongly, missed, or crashes
labels: bug
---

**Do not paste real personal data.** Use synthetic values (for example the test
numbers in `tests/`) that reproduce the problem.

**What happened**

**What you expected**

**Minimal reproduction**

```python
from piiguard import scrub
print(scrub("...", packs=[...], mode="mask"))
```

**Kind of problem**
- [ ] False positive (something that is not PII was redacted)
- [ ] False negative (PII was missed)
- [ ] Crash / error
- [ ] Performance
- [ ] Other

**Environment**
- piiguard version:
- Python version:
- OS:
