# Importación inicial de credenciales ARCA

## Propósito

`cmd/import-credential` importa el archivo `credential.json` generado localmente.
Valida el certificado y la clave con el importador existente, cifra la credencial
con una DEK nueva y la MK activa, y la guarda en PostgreSQL.

El comando no emite comprobantes, no consulta ARCA y no imprime el contenido del
archivo ni material criptográfico.

## Requisitos previos

- Migraciones aplicadas, incluida `000016_credential_import_audit`.
- Tenant existente y activo, con CUIT válido.
- Operador existente y activo para el evento de auditoría.
- Una MK activa en `mk_lifecycle` para el ambiente criptográfico configurado.
- Archivo `credential.json` legible por el proceso.
- Ejecución dentro del entorno autorizado para acceder a la MK. La API HTTP no
  debe recibir ni cargar la MK.

## Permisos

El operador debe existir en la tabla `operator` y estar en estado `active`. El
proceso necesita:

- Lectura del archivo de entrada.
- Lectura del secreto de MK en `MK_SECRET_DIR`.
- Conexión a PostgreSQL con permisos de escritura sobre las tablas de
  credenciales y auditoría.

## Parámetros

- `-tenant-id`: UUID del tenant. Obligatorio.
- `-operator-id`: UUID del operador que queda en la auditoría. Obligatorio.
- `-arca-environment`: `homologacion` o `produccion`. También se aceptan los
  valores existentes `sandbox` y `production`. Obligatorio.
- `-file`: ruta al archivo JSON. Obligatorio.
- `-cuit`: CUIT esperado. Opcional; si se omite, se usa el CUIT del tenant. Si
  se informa, debe coincidir con el tenant y con el certificado.

## Variables de entorno

- `DATABASE_URL`: PostgreSQL con TLS y verificación (`sslmode=verify-full`).
- `MK_SECRET_DIR`: directorio de secretos de MK; por defecto `/run/secrets`.
- `CRYPTO_ENVIRONMENT`: ambiente criptográfico; por defecto `production`.
- `MK_VERSIONS`: versiones de MK disponibles, por ejemplo `1`.
- `PEPPER_ACTIVE_VERSION`: requerido por la configuración compartida del
  proyecto.
- Variables TLS estándar de PostgreSQL, si corresponden.

## Ejemplo de ejecución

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

El resultado solo informa tenant, identificador de credencial, ambientes y
versiones:

```text
credential imported: tenant=... credential=... arca_environment=sandbox crypto_environment=production version=1 dek_version=1 mk_version=1
```

## Seguridad

- El contenido de la credencial no se acepta por argumentos.
- El archivo se lee directamente del sistema de archivos y se limpia de memoria
  al terminar.
- El comando no imprime la credencial, la clave privada, la DEK ni la MK.
- La credencial se persiste solo cifrada con AES-256-GCM.
- El comando rechaza una credencial existente para el mismo tenant y ambiente
  ARCA; no la sobrescribe.
- La operación es atómica: credencial, DEK, versión, envoltura y auditoría se
  confirman o se revierten juntas.
- No se crean archivos temporales con material descifrado.

## Verificación posterior

Consultá la credencial sin pedir material secreto:

```sql
SELECT id, tenant_id, arca_environment, crypto_environment, state, current_version
FROM fiscal_credential
WHERE id = '<credential-id>';

SELECT credential_id, version, dek_version, state, octet_length(ciphertext) AS ciphertext_bytes
FROM credential_version
WHERE credential_id = '<credential-id>';

SELECT credential_id, dek_version, mk_version, state, octet_length(wrapped_dek) AS wrapped_bytes,
       octet_length(salt) AS salt_bytes
FROM dek_wrapper
WHERE credential_id = '<credential-id>';

SELECT occurred_at, actor_id, tenant_id, fiscal_credential_id, arca_environment, result
FROM api_audit_event
WHERE event_type = 'fiscal_credential_imported'
  AND fiscal_credential_id = '<credential-id>';
```

Esperá `state = 'active'`, `current_version = 1`, `ciphertext_bytes` mayor que
el texto plano y `wrapped_bytes = 48`, `salt_bytes = 32`. La auditoría debe
mostrar el operador, el tenant, la credencial y el ambiente ARCA.

No ejecutes este comando con credenciales reales fuera del entorno autorizado.
