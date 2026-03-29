# PII Interceptor — FastAPI Backend

Full NLP-powered backend using spaCy `en_core_web_lg` + Microsoft Presidio.
All PII is encrypted with AES-256-GCM before being stored in SQLite.

---

## File Structure

```
pii-backend/
├── main.py          ← FastAPI app + all routes
├── nlp_engine.py    ← spaCy + Presidio engine + custom Indian recognisers
├── vault.py         ← AES-256-GCM encryption + SQLite schema + queries
├── test_engine.py   ← Standalone NLP test (no server needed)
├── setup.sh         ← One-command install + test
└── requirements.txt
```

---

## Quick Start

```bash
# 1. Install everything + download spaCy model (~780 MB, one time)
bash setup.sh

# 2. Start the server
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Interactive API docs → http://127.0.0.1:8000/docs

---

## Detected PII Types

| Entity Type     | Source          | Risk | Example |
|----------------|-----------------|------|---------|
| EMAIL_ADDRESS  | Presidio        | 2    | a@b.com |
| PHONE_NUMBER   | Presidio        | 2    | +1 555 1234 |
| IN_PHONE       | Custom regex    | 2    | +91 98765 43210 |
| CREDIT_CARD    | Presidio        | 3    | 4111 1111 1111 1111 |
| IBAN_CODE      | Presidio        | 3    | GB29 NWBK... |
| US_SSN         | Presidio        | 3    | 123-45-6789 |
| AADHAAR_NUMBER | Custom regex    | 3    | 2345 6789 0123 |
| IN_PAN         | Custom regex    | 3    | ABCDE1234F |
| PERSON         | spaCy NER       | 2    | Lokesh Kumar |
| LOCATION       | spaCy NER       | 1    | Chennai |
| IP_ADDRESS     | Presidio        | 2    | 192.168.1.1 |
| URL            | Presidio        | 1    | https://... |

---

## API Reference

### POST `/scan`
```json
{
  "text": "My email is lokesh@example.com",
  "domain": "chatgpt.com",
  "session_id": 1
}
```
Response:
```json
{
  "original_length": 30,
  "sanitised_text": "My email is [EMAIL_ADDRESS_1]",
  "pii_detected": true,
  "entities_found": [
    {
      "entity_type": "EMAIL_ADDRESS",
      "mask_tag": "[EMAIL_ADDRESS_1]",
      "risk_level": 2,
      "confidence": 0.85,
      "start": 12,
      "end": 30
    }
  ]
}
```

### GET `/audit?limit=50`
Returns the last N audit records (without raw PII — that stays encrypted).

### GET `/audit/stats`
Summary: total blocked, by entity type, by domain.

### GET `/audit/reveal/{id}`
Decrypts and returns the raw PII for a given record.
> Remove this endpoint or add auth before going to production.

---

## Architecture Notes

**Why AES-256-GCM over CBC?**
GCM includes a 128-bit authentication tag — if anyone modifies the encrypted
blob in vault.db, decryption will throw an exception rather than silently
returning garbage. CBC has no such protection.

**Why is the key in memory only?**
The prototype generates a fresh 32-byte key at startup. Restarting the server
generates a new key, making old vault records unreadable. This is intentional
for the prototype — in production, derive the key from a user passphrase via
PBKDF2 and store the salt (not the key) on disk.

**Why spaCy `en_core_web_lg` and not `sm`?**
The large model (~780 MB) has substantially higher NER accuracy, especially for
the "Park the person vs Park the place" disambiguation that was highlighted as a
key viva defence point.
