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