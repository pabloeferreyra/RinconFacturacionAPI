# RinconFacturacionAPI

API de facturación electrónica en construcción.

## Ejecución local

Se necesita Go 1.26.12 o posterior y una instancia PostgreSQL accesible. Configurá
las siguientes variables de entorno:

- `DATABASE_URL`: URL `postgres` o `postgresql` con host y nombre de base; es
  obligatoria. Si incluye puerto, debe estar entre 1 y 65535. La conexión
  efectiva debe usar TLS con verificación de certificado y nombre de host
  (`sslmode=verify-full`), también en desarrollo y migraciones.
- `HTTP_ADDR`: dirección de escucha `host:puerto`; por defecto `:8080`.
- `LOG_LEVEL`: `DEBUG`, `INFO`, `WARN` o `ERROR`, sin distinción entre
  mayúsculas y minúsculas; por defecto `INFO`.

Por ejemplo, en PowerShell, adaptando la URL a la configuración local:

```powershell
$env:DATABASE_URL = 'postgres://localhost:5432/facturacion?sslmode=verify-full'
go run ./cmd/api
```

El servidor PostgreSQL debe ofrecer TLS con un certificado válido para el host
configurado. Para una CA privada, suministrá su certificado mediante
`sslrootcert` en la URL o `PGSSLROOTCERT`; los nombres y rutas deben corresponder
al entorno. La configuración de pgx puede usar variables `PG*`, por lo que la
aplicación valida la configuración TLS efectiva y rechaza destinos alternativos
sin verificación.

La URL del ejemplo no incluye credenciales. No subas valores reales ni secretos
al repositorio. La aplicación conserva los endpoints existentes `GET /healthz`
y `GET /readyz`; este último comprueba la conexión a PostgreSQL.

Para ejecutar las pruebas:

```powershell
go test ./...
```

## Integración continua

CI se ejecuta en cada push a `main`, en pull requests dirigidos a `main` y
manualmente. Comprueba formato, `go vet`, tests con detector de carreras,
compilación, integridad de módulos y vulnerabilidades alcanzables con
`govulncheck`. La prueba de integración PostgreSQL se omite en CI porque no se
configura `MIGRATIONS_TEST_DATABASE_URL`.

Antes de integrar cambios a `main`, verificá que CI haya finalizado
correctamente. La ejecución de la prueba de integración con PostgreSQL real
requiere una base de prueba y se realiza por separado.

## Migraciones PostgreSQL

Las migraciones son SQL versionado en `migrations/sql/` y están embebidas en
`cmd/migrate`. El comando usa la misma variable `DATABASE_URL` que la API, no
acepta credenciales por argumentos y utiliza una conexión PostgreSQL dedicada.
El driver de `golang-migrate` coordina ejecuciones concurrentes con un bloqueo
asesor de PostgreSQL.

Ejecutá las migraciones locales explícitamente:

```powershell
$env:DATABASE_URL = 'postgres://localhost:5432/facturacion?sslmode=verify-full'
go run ./cmd/migrate
```

El comando indica cuándo no hay migraciones pendientes o se completaron las
migraciones únicamente después de cerrar correctamente los recursos. Ante un
error de cierre, informa el fallo sin registrar éxito. La primera ejecución
crea `schema_migrations`, tabla técnica de seguimiento, y las tablas de tenants,
credenciales fiscales, MK, envolturas, workers, accesos, leases, evidencia y
eventos de auditoría, aplicaciones y API Keys. Las
migraciones no se ejecutan al iniciar la API para
evitar que cada réplica intente cambiar el esquema durante el arranque y para
mantener el cambio de esquema como una operación de despliegue controlada.

### Crear una migración

Elegí una versión numérica de seis dígitos superior a las existentes y agregá
ambos archivos:

```text
migrations/sql/000001_descripcion.up.sql
migrations/sql/000001_descripcion.down.sql
```

Como los SQL se embeben en el ejecutable, recompilá `cmd/migrate` después de
agregar una migración.

El `.up.sql` aplica el cambio y el `.down.sql` lo revierte cuando esa operación
sea segura. Si una migración ya se aplicó en algún entorno, no la edites: creá
una versión nueva. No incluyas secretos ni credenciales. Cada archivo se envía
completo a pgx, que admite varias sentencias en el mismo comando sin que el
runner las separe por `;`. Las operaciones que necesiten una transacción
atómica deben declararla explícitamente. Operaciones que PostgreSQL no permite
dentro de una transacción requieren una migración separada y un procedimiento
de despliegue apropiado. En la sesión dedicada, PostgreSQL limita cada espera
de bloqueo a 10 segundos (`lock_timeout`), tanto al inicializar el driver como
al ejecutar migraciones; también aplica a otros bloqueos solicitados por el
SQL. El timeout interno de `golang-migrate` es de 30 segundos y no cancela la
consulta por sí mismo. Cada ejecución SQL de migración tiene un límite de 30
segundos. Ante `Ctrl+C` o `SIGTERM`, la espera activa del bloqueo no se cancela
inmediatamente: puede durar hasta el timeout de PostgreSQL. Las migraciones
se detienen en un límite seguro; la ejecución activa puede terminar antes de
salir o alcanzar su límite. Fallas de red pueden retrasar estos límites.

La reversión de la migración de tenants y credenciales solo está permitida si
sus cuatro tablas están vacías. Las versiones de credenciales no pueden
eliminarse ni modificarse en sus campos de contenido; solo pueden cambiar sus
estados y fechas de estado. `updated_at` debe actualizarse al modificar un tenant
o una credencial. La aplicación deberá validar el contexto criptográfico
canónico antes de usarlo. Un intento de reversión con datos mediante
`golang-migrate` puede dejar la versión marcada como `dirty`; inspeccioná y
resolvé ese estado según el procedimiento de recuperación.

La migración de MK y envolturas también rechaza su reversión si cualquiera de
sus dos tablas contiene datos. Una envoltura solo se inserta con la MK activa y
no puede borrarse: su identidad, nonce, contexto y fecha de creación son
inmutables. Se pueden actualizar estado, versión de fila y fechas de transición;
`wrapped_dek` solo puede vaciarse al purgar y una purga no puede revertirse.
La purga lógica no elimina copias en backups o WAL. Esta etapa no implementa
el protocolo de rotación ni autoriza por sí sola la destrucción física de una
MK. Pasar una MK a `destroyed` exige una transacción `READ COMMITTED` y ninguna
envoltura dependiente en un estado distinto de `purged`; otros aislamientos se
rechazan para evitar una verificación basada en un snapshot anterior.

La migración de workers rechaza su reversión si cualquiera de sus cuatro tablas
contiene datos. La admisión de un lease bloquea primero la MK y comprueba su
estado y generación, la instancia y su acceso; rechaza instancias con evidencia
de terminación. La admisión, la terminación de una instancia y el registro de
evidencia de cierre ordenado requieren `READ COMMITTED`.
La evidencia de terminación es única por época y puede respaldar leases de esa
instancia para distintas MK; para encontrarlas se relaciona la evidencia con
los accesos de esa época. Los leases `stalled` requieren resolución con
referencia y responsable; nunca vuelven a `open`. Una operación solo puede
tener un lease `open` o `stalled` por ambiente criptográfico y versión de MK,
independientemente del worker; los estados terminales permiten reintentos.
El protocolo completo de
drenaje, la validación externa de evidencia Swarm y el fencing antes de cada
uso criptográfico siguen pendientes. Los datos de evidencia no deben contener
secretos.

La auditoría criptográfica es append-only y su migración solo puede revertirse
si no existen eventos. Los actores externos y las referencias de evidencia son
UUID opacos; el actor worker referencia su instancia exacta. No hay campos de
metadatos libres ni material criptográfico. Los eventos exitosos de lease y de
envoltura identifican el lease o la envoltura exactos. Los productores deben generar
identificadores sin secretos y no registrar errores SQL sin sanear: los tipos
por sí solos no pueden comprobar su contenido. Los eventos de cambios en la
base pueden insertarse en la misma transacción; para conservar un fallo luego
de un rollback se necesita otra transacción. Si el recurso fallido aún no
existe, sus identificadores se registran en campos de intento sin FK; una
correlación puede vincular el evento con otros registros. Las protecciones no
impiden alteraciones por superusuarios o administradores del servidor.

La migración de aplicaciones agrega estado a los tenants y conserva el historial
de API Keys y auditoría. Su reversión requiere las tres tablas nuevas vacías y
todos los tenants activos. Deshabilitar un tenant o aplicación no revoca claves
automáticamente: el futuro servicio deberá hacerlo en la misma transacción.
Las claves revocadas no se reactivan. PostgreSQL almacena solo el HMAC del
token, nunca el token ni el pepper; su provisión y rotación siguen pendientes.

La autenticación de API Keys usa el formato aprobado
`rfk_{key_id}_{secret}`: UUID en 32 caracteres hexadecimales minúsculos y
secreto de 32 bytes en base64url sin padding. El parseo será por posiciones
fijas; la verificación calcula HMAC-SHA256 del token completo con el pepper de
la versión correspondiente y compara en tiempo constante. El middleware protege
las rutas no públicas; salud y disponibilidad permanecen públicas. El pepper no
está en PostgreSQL y el cargador existente valida las versiones requeridas.

Para probar el bloqueo con PostgreSQL real, configurá
`MIGRATIONS_TEST_DATABASE_URL` con una base de prueba que cumpla la política TLS
y ejecutá
`go test -count=1 ./internal/dbmigrate -run TestPostgresAdvisoryLock`. La prueba
crea y elimina un esquema aislado y requiere permisos para hacerlo.
Con la misma configuración, `go test -count=1 ./internal/dbmigrate -run
TestPostgresCredentialsMigration` verifica la migración de negocio.
`go test -count=1 ./internal/dbmigrate -run TestPostgresWorkerMKMigration`
verifica las restricciones y carreras de la migración de workers.
`go test -count=1 ./internal/dbmigrate -run TestPostgresMKAuditMigration`
verifica la migración de auditoría.
`go test -count=1 ./internal/dbmigrate -run TestPostgresAPIApplicationsMigration`
verifica la migración de aplicaciones y API Keys.

### Consultar versión y resolver fallas

Conectate a la base mediante un cliente PostgreSQL autorizado y consultá:

```sql
SELECT version, dirty FROM schema_migrations;
```

`dirty = true` significa que una migración falló o se interrumpió y el esquema
puede haber quedado parcialmente modificado. El ejecutable detiene las
siguientes migraciones y no limpia ni fuerza versiones automáticamente. Ante
ese estado:

1. Detené nuevos despliegues y conservá los logs y backups pertinentes.
2. Identificá la versión, revisá el SQL y compará el esquema real con el estado
   esperado por esa migración.
3. Decidí una reparación o restauración con revisión operativa; verificá su
   resultado antes de alterar manualmente el registro de versión.
4. Reanudá las migraciones solo cuando el estado real y el versionado vuelvan a
   coincidir.

No ejecutes una migración fallida de nuevo ni marques una versión como limpia
sin determinar qué sentencias llegaron a aplicarse. En producción, este comando
debe ejecutarse como una única tarea controlada antes del despliegue de la API;
la configuración de Docker o Dokploy se definirá en una etapa posterior.
## Aprovisionamiento inicial de Master Keys (MK)

`cmd/mk-generate` genera una MK de 256 bits con `crypto/rand` y la escribe como
64 caracteres hexadecimales en minúsculas en un archivo `0600` fuera de
`/run/secrets`. Rechaza sobrescribir archivos y destinos inválidos. No ejecuta
Docker ni imprime el material:

```powershell
go run ./cmd/mk-generate -file C:\ruta-temporal-protegida\rf-mk-production-v1
```

El operador crea el Docker Swarm Secret con el archivo generado:

```powershell
docker secret create rf-mk-production-v1 C:\ruta-temporal-protegida\rf-mk-production-v1
```

Docker Swarm lo monta en `/run/secrets/rf-mk-production-v1` en solo lectura.
Ese punto de montaje existe dentro del contenedor, no en el host. Por eso la
activación no se ejecuta con `go run` en PowerShell: debe correr en un entorno
Linux que tenga realmente montado el Docker Swarm Secret.

`cmd/mk-activate` carga la MK con el keyring existente y registra y activa la
versión en `mk_lifecycle` junto con los eventos `mk_provisioned` y
`mk_activated` en `mk_audit_event`, todo en una única transacción. El
procedimiento portable para Docker Swarm usa un servicio temporal con una imagen
que contiene el binario `mk-activate`:

```dockerfile
FROM golang:1.26.12-alpine AS builder
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/mk-activate ./cmd/mk-activate

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/mk-activate /app/mk-activate
ENTRYPOINT ["/app/mk-activate"]
```

Construí la imagen (por ejemplo, `docker build -f Dockerfile.mk-activate -t
rf-mk-activate:local .`), creá el servicio temporal y eliminá el servicio al
terminar:

```bash
docker service create \
  --name rf-mk-activate-v1 \
  --replicas 1 \
  --restart-condition none \
  --network <red-con-postgres> \
  --secret rf-mk-production-v1 \
  --env MK_SECRET_DIR=/run/secrets \
  --env CRYPTO_ENVIRONMENT=production \
  --env MK_VERSIONS=1 \
  --env PEPPER_ACTIVE_VERSION=1 \
  --env DATABASE_URL='postgres://app@db.example:5432/facturacion?sslmode=verify-full' \
  rf-mk-activate:local \
  -version 1 \
  -operator-id 44444444-4444-4444-8444-444444444444
docker service ps rf-mk-activate-v1 --no-trunc
docker service logs rf-mk-activate-v1
docker service rm rf-mk-activate-v1
```

El servicio monta `rf-mk-production-v1` como secreto externo, usa
`MK_SECRET_DIR=/run/secrets`, `CRYPTO_ENVIRONMENT=production` y `MK_VERSIONS=1`,
tiene acceso a PostgreSQL con TLS verificado, ejecuta el comando una sola vez y
termina. Si la CA de PostgreSQL es privada, suministrala como otro secreto y
agregá `sslrootcert` a `DATABASE_URL`.

La activación es idempotente solo si la versión ya está en `active`. Si existe
en otro estado, falla sin modificarla. El material de la MK nunca se imprime ni
se guarda en PostgreSQL. La generación rechaza directorios con escritura para
grupo u otros en Unix, resuelve la ruta real del directorio y no sigue enlaces
simbólicos en el destino; en Windows, `Chmod(0600)` no garantiza por sí solo una
ACL restrictiva. Procedimiento completo, servicio temporal, verificación de
`mk_lifecycle`, precauciones con el archivo temporal y tratamiento de fallas en
`docs/operacion/aprovisionamiento-mk.md`.

## Sincronización de numeración fiscal

`cmd/sync-numbering` prepara explícitamente la numeración de un punto de venta
y tipo de comprobante antes de habilitar la emisión. No emite comprobantes ni
crea operaciones.

Ejecutá:

```powershell
$env:DATABASE_URL = 'postgres://localhost:5432/facturacion?sslmode=verify-full'
$env:MK_SECRET_DIR = 'C:\ruta\secretos'
$env:CRYPTO_ENVIRONMENT = 'production'
$env:MK_VERSIONS = '1'
$env:PEPPER_ACTIVE_VERSION = '1'
go run ./cmd/sync-numbering `
  -tenant-id 11111111-1111-4111-8111-111111111111 `
  -credential-id 3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b `
  -operator-id 44444444-4444-4444-8444-444444444444 `
  -arca-environment sandbox `
  -pos-number 1 `
  -cbte-type 1
```

Argumentos obligatorios:

- `-tenant-id`: identificador del tenant.
- `-credential-id`: identificador de la credencial fiscal persistida.
- `-operator-id`: operador activo que autoriza el acceso administrativo y queda
  en la auditoría.
- `-arca-environment`: `sandbox` o `production`.
- `-pos-number`: punto de venta.
- `-cbte-type`: tipo de comprobante.

Variables de entorno necesarias: `DATABASE_URL`, `MK_SECRET_DIR`,
`CRYPTO_ENVIRONMENT`, `MK_VERSIONS`, `PEPPER_ACTIVE_VERSION` y las variables
usuales de configuración TLS de PostgreSQL.

El comando usa el guard administrativo, no el guard de emisión. Verifica operador
activo, tenant activo, credencial activa y versión actual, CUIT, ambiente ARCA,
ambiente criptográfico, MK activa, DEK, versión y envoltura. Registra el evento
`fiscal_credential_accessed` en `api_audit_event` dentro de la misma transacción
que mantiene los bloqueos del desbloqueo y vuelve a validar la
autorización antes de firmar el ticket WSAA. Después obtiene el ticket usando la
custodia existente y consulta `FECompUltimoAutorizado`. Si la secuencia no existe, la inicializa con el número
informado por ARCA. Si ya existe, la sincroniza. Imprime el número informado por
ARCA, el anterior autorizado, el resultante y si se actualizó.

Si ARCA informa un número menor al registrado localmente, el comando falla con
un error de inconsistencia. En ese caso no se reduce ningún contador ni se
sobrescribe información local; se requiere intervención operativa.

Cada combinación de CUIT, ambiente ARCA, punto de venta y tipo de comprobante
debe prepararse antes de emitir comprobantes.

## Importación inicial de credenciales ARCA

`cmd/import-credential` importa el archivo `credential.json` generado localmente.
Valida el certificado y la clave con el importador existente, cifra la credencial
con una DEK nueva y la MK activa, y la persiste en PostgreSQL. No consulta ARCA,
no emite comprobantes y no imprime el contenido del archivo.

Requisitos: migraciones aplicadas, tenant activo, operador activo, una MK activa
para el ambiente criptográfico y ejecución dentro del entorno autorizado para
acceder a la MK. La API HTTP no debe cargar ni recibir la MK.

```powershell
$env:DATABASE_URL = 'postgres://app@db.example:5432/facturacion?sslmode=verify-full'
$env:MK_SECRET_DIR = 'C:\ruta\secretos'
$env:CRYPTO_ENVIRONMENT = 'production'
$env:MK_VERSIONS = '1'
$env:PEPPER_ACTIVE_VERSION = '1'
go run ./cmd/import-credential `
  -tenant-id 11111111-1111-4111-8111-111111111111 `
  -operator-id 44444444-4444-4444-8444-444444444444 `
  -arca-environment homologacion `
  -file C:\ruta\credential.json
```

Parámetros obligatorios: `-tenant-id`, `-operator-id`, `-arca-environment` y
`-file`. `-arca-environment` acepta `homologacion` o `produccion`; también se
aceptan `sandbox` y `production`. `-cuit` es opcional y, si se omite, se usa el
CUIT del tenant.

El comando rechaza credenciales duplicadas para el mismo tenant y ambiente ARCA,
no sobrescribe datos y registra el evento `fiscal_credential_imported` en
`api_audit_event` dentro de la misma transacción. La credencial, la DEK, la
versión y la envoltura se confirman o se revierten juntas.

Procedimiento completo y consultas de verificación en
`docs/operacion/importacion-credenciales.md`.

## Despliegue con Docker y Dokploy

### Arquitectura de procesos

La aplicación tiene tres procesos independientes:

- `cmd/api`: API HTTP.
- `cmd/worker`: procesamiento de emisión y reconciliación.
- `cmd/migrate`: migraciones PostgreSQL de ejecución puntual.

API y worker usan la misma imagen Docker. Las migraciones se ejecutan explícitamente
antes de iniciar o actualizar API y worker.

### Construcción de la imagen

```powershell
docker build -t rincon-facturacion-api:latest .
```

La imagen contiene `/app/api`, `/app/worker` y `/app/migrate`. No contiene secretos.

### Ejecución local con Docker Compose

1. Copiá `.env.example` a `.env`.
2. Ajustá `DATABASE_URL` a la instancia PostgreSQL alcanzable desde los contenedores.
3. Creá los directorios de secretos y colocá los archivos correspondientes.
4. Ejecutá las migraciones:
   ```powershell
   docker compose --profile migrate run --rm migrate
   ```
5. Iniciá API y worker:
   ```powershell
   docker compose up -d api worker
   ```

El servicio `migrate` tiene profile `migrate`; no se inicia con `docker compose up`.

### Migraciones

Las migraciones deben ejecutarse antes de iniciar la nueva versión de API y worker:

```powershell
docker compose --profile migrate run --rm migrate
```

Si una migración falla, detené el despliegue y revisá el estado antes de continuar.

### Variables de entorno

API:

- `DATABASE_URL`
- `HTTP_ADDR`
- `LOG_LEVEL`
- `PEPPER_DIR`
- `PEPPER_ACTIVE_VERSION`

Worker:

- `DATABASE_URL`
- `LOG_LEVEL`
- `MK_SECRET_DIR`
- `CRYPTO_ENVIRONMENT`
- `MK_VERSIONS`
- `WORKER_COUNT`
- `WORKER_POLL_INTERVAL`
- `WORKER_HEARTBEAT_INTERVAL`
- `WORKER_RECOVERY_INTERVAL`
- `WORKER_LEASE_EXPIRY`
- `WORKER_BATCH_SIZE`
- `WORKER_ID`

Migraciones:

- `DATABASE_URL`

### Secretos

- Montá los archivos de pepper en `PEPPER_HOST_DIR`, que se monta en `/run/secrets`.
- Montá los archivos de MK en `MK_SECRET_HOST_DIR`, que se monta en `/run/secrets`.
- No versiones `.env`, MK, pepper ni credenciales fiscales.
- No incluyas secretos como argumentos de construcción Docker.

### PostgreSQL externo

PostgreSQL no forma parte de este despliegue. La conexión se configura con
`DATABASE_URL`, usando una dirección y puerto realmente alcanzables desde los
contenedores.

Si API, worker y PostgreSQL están en proyectos separados de Dokploy, no asumas
que comparten red. Creá una red Docker externa compartida y conectá los servicios
que la necesiten. Documentá el nombre real de la red en tu entorno; este
repositorio no fija uno.

La conexión debe mantener `sslmode=verify-full`.

### Configuración en Dokploy

1. Creá una aplicación Docker Compose.
2. Usá el `Dockerfile` y `docker-compose.yml` de este repositorio.
3. Configurá las variables de entorno en Dokploy.
4. Montá los secretos necesarios en los contenedores.
5. Configurá la conectividad con PostgreSQL externo mediante `DATABASE_URL`.
6. Ejecutá `migrate` antes de actualizar API y worker.
7. Actualizá API y worker de forma independiente.

### Health checks y apagado

- `/healthz` comprueba la disponibilidad básica del proceso API.
- `/readyz` comprueba PostgreSQL.
- El worker no expone endpoint propio de salud.
- Docker concede tiempo de gracia para el apagado ordenado.
- La indisponibilidad temporal de ARCA no impide iniciar la API.

### Diagnóstico habitual

- Si las migraciones fallan, revisá `DATABASE_URL`, TLS y permisos.
- Si el worker no puede usar una MK, revisá `MK_SECRET_DIR`, `CRYPTO_ENVIRONMENT`,
  `MK_VERSIONS` y el estado de `mk_lifecycle`.
- Si la API no está lista, revisá `/readyz` y la conectividad a PostgreSQL.

## Observabilidad

Ver `docs/observability.md` para configuracion de `LOG_FORMAT`, `LOG_LEVEL`, campos de correlacion, consultas operativas y alertas sugeridas.
