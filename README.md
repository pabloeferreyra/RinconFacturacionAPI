# RinconFacturacionAPI

API de facturación electrónica en construcción.

## Ejecución local

Se necesita Go 1.25 o posterior y una instancia PostgreSQL accesible. Configurá
las siguientes variables de entorno:

- `DATABASE_URL`: URL `postgres` o `postgresql` con host y nombre de base; es
  obligatoria. Si incluye puerto, debe estar entre 1 y 65535.
- `HTTP_ADDR`: dirección de escucha `host:puerto`; por defecto `:8080`.
- `LOG_LEVEL`: `DEBUG`, `INFO`, `WARN` o `ERROR`, sin distinción entre
  mayúsculas y minúsculas; por defecto `INFO`.

Por ejemplo, en PowerShell, adaptando la URL a la configuración local:

```powershell
$env:DATABASE_URL = 'postgres://localhost:5432/facturacion'
go run ./cmd/api
```

La URL del ejemplo no incluye credenciales. No subas valores reales ni secretos
al repositorio. La aplicación conserva los endpoints existentes `GET /healthz`
y `GET /readyz`; este último comprueba la conexión a PostgreSQL.

Para ejecutar las pruebas:

```powershell
go test ./...
```