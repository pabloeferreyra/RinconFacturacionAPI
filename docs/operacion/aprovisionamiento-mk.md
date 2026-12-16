# Aprovisionamiento inicial de Master Keys (MK)

## Propósito

Este procedimiento genera una MK de 256 bits, la incorpora como Docker Swarm
Secret y registra su versión como `active` en `mk_lifecycle`. La generación y la
activación son operaciones separadas y controladas por el operador.

El material de la MK nunca se imprime, no se registra en logs, no se pasa por
argumentos de línea de comandos y no se almacena en PostgreSQL. Tampoco se crea
un endpoint HTTP ni el servidor HTTP administra MK.

## Requisitos previos

- Migraciones aplicadas, incluidas `000002_mk_wrappers` y `000004_mk_audit_event`.
- Operador existente y activo en la tabla `operator`.
- Acceso a PostgreSQL con TLS y verificación (`sslmode=verify-full`) y permisos
  de escritura sobre `mk_lifecycle` y `mk_audit_event`.
- Docker Swarm inicializado si se usa Docker Swarm Secrets.
- Ejecución en un host y con un usuario autorizados para manejar material
  criptográfico.

## 1. Generar una MK

Elegí un archivo de destino explícito fuera de `/run/secrets`, en un directorio
controlado y con permisos restringidos. El comando:

- Usa solo `crypto/rand` para generar 32 bytes.
- Escribe 64 caracteres hexadecimales en minúsculas.
- Crea el archivo con permisos `0600`.
- Rechaza sobrescribir un archivo existente.
- Rechaza `/run/secrets` y destinos inválidos.
- No ejecuta Docker ni crea el secreto automáticamente.

Ejemplo:

```powershell
go run ./cmd/mk-generate -file <ruta-temporal-protegida>/rf-mk-production-v1
```

Salida esperada, sin contenido de la MK:

```text
MK file generated: <ruta-temporal-protegida>/rf-mk-production-v1
```

El archivo generado se usará solo para crear el secreto de Swarm. No crees
copias innecesarias.

## 2. Crear el Docker Swarm Secret

Con el archivo generado, el operador crea el secreto con el nombre exacto que
espera el keyring:

```powershell
docker secret create rf-mk-production-v1 <ruta-temporal-protegida>/rf-mk-production-v1
```

El nombre sigue el formato del keyring: `rf-mk-<ambiente>-v<versión>`. Para el
primer aprovisionamiento de producción:

```text
rf-mk-production-v1
```

## 3. Montar el secreto en `/run/secrets`

En el servicio de Docker Swarm que necesite la MK (por ejemplo, el worker y los
comandos administrativos autorizados), declaralo como secreto externo:

```yaml
services:
  worker:
    secrets:
      - rf-mk-production-v1

secrets:
  rf-mk-production-v1:
    external: true
```

Docker Swarm monta el secreto en `/run/secrets/rf-mk-production-v1` en modo de
solo lectura. No escribas dentro de `/run/secrets`: esa ruta es administrada por
Docker. Configurá en el contenedor:

```env
MK_SECRET_DIR=/run/secrets
CRYPTO_ENVIRONMENT=production
MK_VERSIONS=1
```

El keyring valida el archivo: 64 caracteres hexadecimales en minúsculas
correspondientes a 32 bytes, con salto de línea final opcional. Un secreto
faltante, con formato inválido, con longitud incorrecta o todo en cero impide
continuar.

## 4. Validar y activar la MK

Con el secreto montado y la base accesible, ejecutá:

```powershell
$env:DATABASE_URL = 'postgres://app@db.example:5432/facturacion?sslmode=verify-full'
$env:MK_SECRET_DIR = '/run/secrets'
$env:CRYPTO_ENVIRONMENT = 'production'
$env:MK_VERSIONS = '1'
$env:PEPPER_ACTIVE_VERSION = '1'
go run ./cmd/mk-activate `
  -version 1 `
  -operator-id 44444444-4444-4444-8444-444444444444
```

Parámetros:

- `-version`: versión de MK a registrar y activar. Debe estar incluida en
  `MK_VERSIONS`.
- `-operator-id`: UUID de un operador activo. Queda como actor de auditoría.

El comando carga la MK con el keyring existente, valida el material y, dentro
de una sola transacción:

1. Bloquea y verifica que el operador esté activo.
2. Consulta `mk_lifecycle` para el ambiente y la versión.
3. Si la versión no existe, la inserta en estado `active` con
   `fence_generation = 0`.
4. Registra los eventos `mk_provisioned` y `mk_activated` en `mk_audit_event`.
5. Confirma la transacción. Ante cualquier fallo hace rollback completo.

Si la versión ya existe en estado `active`, la operación es idempotente: no
modifica filas y no agrega eventos de auditoría. Si existe en otro estado
(`retiring`, `retired` o `destroyed`), falla sin modificarla.

La salida solo informa metadatos:

```text
MK activation completed: crypto_environment=production version=1 state=active created=true
```

## 5. Verificar el estado de `mk_lifecycle`

Con un cliente PostgreSQL autorizado:

```sql
SELECT crypto_environment, mk_version, state, fence_generation, created_at
FROM mk_lifecycle
WHERE crypto_environment = 'production' AND mk_version = 1;

SELECT id, event_type, occurred_at, actor_type, actor_id,
       crypto_environment, mk_version, result
FROM mk_audit_event
WHERE crypto_environment = 'production' AND mk_version = 1
ORDER BY occurred_at, event_type;
```

Esperá una fila en `mk_lifecycle` con `state = 'active'` y
`fence_generation = 0`, y dos eventos exitosos: `mk_provisioned` y
`mk_activated`, con `actor_type = 'operator'`.

## 6. Precauciones con el archivo temporal

- Guardá el archivo solo en el host controlado y con permisos `0600`.
- No lo agregues al repositorio, a imágenes Docker, a backups sin protección ni
  a logs.
- Después de crear el Docker Swarm Secret, eliminá el archivo temporal según la
  política del entorno.
- Borrar un archivo no garantiza su eliminación física del dispositivo: pueden
  quedar copias en backups, snapshots, swap, caché o medios subyacentes. El
  operador debe gestionar el dispositivo y el archivo con las precauciones
  correspondientes.
- No uses `/run/secrets` como destino de generación; ese directorio es de solo
  lectura para los contenedores.

## 7. Qué hacer si la operación falla

- **Secreto faltante o formato inválido:** verificá que el secreto se llame
  `rf-mk-production-v1`, que esté montado en `MK_SECRET_DIR` y que su contenido
  cumpla el formato del keyring. No registres ni actives nada hasta corregirlo.
- **Versión no configurada:** agregá la versión a `MK_VERSIONS` y verificá que
  su secreto exista.
- **Operador inválido o deshabilitado:** usá un operador activo autorizado.
- **Versión existente en estado incompatible:** no edites `mk_lifecycle` por
  SQL ni fuerces la activación. Detené el procedimiento y revisá el estado
  operativo; no hay rotación ni recuperación automática en este comando.
- **Fallo de transacción o auditoría:** la transacción se revierte y no queda un
  lifecycle parcial. Revisá logs y conectividad; volvé a ejecutar el mismo
  comando solo si el estado de `mk_lifecycle` sigue sin la versión.
- **Falla la conexión TLS:** corregí `DATABASE_URL` o los certificados. El
  comando rechaza conexiones sin verificación de certificado y nombre de host.
