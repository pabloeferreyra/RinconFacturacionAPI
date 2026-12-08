# Database migrations

Add SQL migrations under `migrations/sql/` in version order using six-digit
versions:

```text
migrations/sql/000001_description.up.sql
migrations/sql/000001_description.down.sql
```

Keep applied migrations immutable. Add a new version to correct or extend the
schema. Do not put credentials or other secrets in migration files.
