# Observabilidad operativa

## Configuracion de logging

Variables de entorno:

- `LOG_LEVEL`: `DEBUG`, `INFO`, `WARN` o `ERROR`. Predeterminado: `INFO`.
- `LOG_FORMAT`: `json` o `text`. Predeterminado: `json`.

Todos los comandos (`api`, `worker`, `migrate`, `sync-numbering`) usan la misma inicializacion.

Ejemplo JSON:

```json
{"time":"2026-12-13T00:00:00Z","level":"INFO","msg":"operation created","request_id":"...","operation_id":"...","tenant_id":"...","state":"pending"}
```

## Campos de correlacion

- `request_id`
- `operation_id`
- `attempt_id`
- `lease_id`
- `worker_instance_id`
- `process_epoch`
- `tenant_id` (UUID, solo donde sea necesario)
- `operation_state`
- `attempt_kind`
- `arca_environment`
- `duration_ms`
- `outcome`
- `error_code`

## Eventos relevantes

API:

- Creacion de operacion: inicio, finalizacion y error.

Worker:

- Inicio y finalizacion de procesamiento de operacion.
- Adquisicion de lease.
- Obtencion de ticket WSAA.
- Envio de solicitud WSFEv1.
- Interpretacion de respuesta.
- Persistencia del resultado.
- Errores de heartbeat.
- Reconciliacion: fallos.

## Consultas operativas (solo lectura)

Operaciones por estado:

```sql
SELECT state, count(*) AS total
FROM invoice_operation
GROUP BY state
ORDER BY state;
```

Operaciones uncertain:

```sql
SELECT id, tenant_id, created_at, updated_at
FROM invoice_operation
WHERE state = 'uncertain'
ORDER BY updated_at DESC;
```

Reconciliaciones por estado y antiguedad:

```sql
SELECT state, count(*) AS total,
       min(requested_at) AS oldest_requested_at
FROM reconciliation_request
GROUP BY state
ORDER BY state;
```

Solicitudes requested con antiguedad mayor a 10 minutos:

```sql
SELECT id, operation_id, requested_at
FROM reconciliation_request
WHERE state = 'requested'
  AND requested_at < now() - interval '10 minutes'
ORDER BY requested_at;
```

Leases abiertos y vencidos:

```sql
SELECT id, operation_id, worker_instance_id, state, heartbeat_at
FROM mk_usage_lease
WHERE state IN ('open', 'processing')
  AND heartbeat_at < now() - interval '30 seconds'
ORDER BY heartbeat_at;
```

Intentos por tipo y resultado:

```sql
SELECT attempt_kind, status, count(*) AS total
FROM issuance_attempt
GROUP BY attempt_kind, status
ORDER BY attempt_kind, status;
```

Workers registrados y terminados:

```sql
SELECT id, worker_id, process_epoch, started_at, terminated_at
FROM worker_instance
ORDER BY started_at DESC;
```

Eventos de auditoria criptografica por tipo:

```sql
SELECT event_type, count(*) AS total
FROM mk_audit_event
GROUP BY event_type
ORDER BY event_type;
```

## Alertas sugeridas

| Alerta | Condicion |
|---|---|
| Operacion incierta | Operaciones en `uncertain` que requieren conciliacion |
| Reconciliacion pendiente | Solicitudes `requested` con antiguedad mayor a 10 minutos |
| Reconciliacion fallida | Solicitudes `failed` |
| Lease vencido | Lease abierto cuyo heartbeat supero el expiry configurado |
| Worker terminado | Instancia con `terminated_at` informado |
| Errores externos reiterados | Agregacion de errores WSAA/WSFEv1 en logs |

Los umbrales temporales y notificaciones requieren un sistema externo de monitoreo o alertas.

## Limitaciones actuales

- El heartbeat actual esta asociado a leases y no acredita la disponibilidad del proceso cuando esta ocioso.
- No existe endpoint `/metrics` ni integracion con Prometheus/Grafana en esta etapa.
- No se implementan reintentos automaticos de reconciliacion.
```

Now update README? Add section maybe. Let's append a short reference.<|end|><|start|> fileList=$(glob pattern=README.md)