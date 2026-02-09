# API Presenze

Questa guida descrive le API disponibili e le modalità di autenticazione.

## Autenticazione

Sono supportate due modalità:

1. **Sessione web**
   - Usata dall'interfaccia web.
   - Effettua login via `/login` e mantieni i cookie di sessione.

2. **Chiave API**
   - Per applicazioni desktop o integrazioni.
   - Includi l'header: `X-API-Key: <token>`.
  - Le chiavi hanno permessi granulari (`presenze`, `utenti`, `audit`, `storico`).

## Permessi

- `presenze`: gestione sedi, persone e timbrature.
- `utenti`: gestione utenti e chiavi API.
- `audit`: lettura audit log.
- `storico`: accesso a eventi e riepiloghi di presenza storici.

## Endpoints

### Health
- `GET /health` → stato del servizio.

### Autenticazione web
- `GET /login` → pagina di login.
- `POST /login` → login (form).
- `POST /logout` → logout.

### Profilo
- `GET /me` → info utente loggato (solo sessione).

### Sedi
- `POST /sites` → crea sede. (permesso: `presenze`)
- `GET /sites` → lista sedi. (permesso: `presenze`)

### Persone
- `POST /people` → crea persona. (permesso: `presenze`)
- `GET /people?site_id=<id>` → lista persone per sede. (permesso: `presenze`)

### Timbrature
- `POST /enter` → registra entrata. (permesso: `presenze`)
- `POST /exit` → registra uscita. (permesso: `presenze`)
- `GET /status/site/{site_id}` → stato presenze per sede. (permesso: `presenze`)

### Utenti
- `GET /users` → lista utenti. (permesso: `utenti`)
- `POST /users` → crea utente. (permesso: `utenti`)
- `PATCH /users/{user_id}` → aggiorna utente (permessi, attivo). (permesso: `utenti`)

### Audit
- `GET /audit-logs?limit=100` → ultimi eventi. (permesso: `audit`)

### Storico presenze
- `GET /attendance-events?from=&to=&person_id=&site_id=&page=&page_size=` → lista eventi. (permesso: `storico`)
- `GET /attendance-summary?date=&person_id=&site_id=` → riepilogo giornaliero. (permesso: `storico`)

### Chiavi API
- `GET /api-keys` → lista chiavi API. (permesso: `utenti`)
- `POST /api-keys` → crea chiave API (ritorna token una sola volta). (permesso: `utenti`)
- `DELETE /api-keys/{key_id}` → revoca chiave API. (permesso: `utenti`)

## Esempi

### Creare una chiave API
```bash
curl -X POST http://localhost:8000/api-keys \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{"name":"Desktop reception","permissions":["presenze"]}'
```

### Usare una chiave API
```bash
curl -X POST http://localhost:8000/enter \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <token>" \
  -d '{"site_id":1,"person_id":42}'
```
