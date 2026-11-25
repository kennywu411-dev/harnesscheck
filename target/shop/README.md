# shop analytics

dbt project for the shop data team. Models live in `models/`, run them with `dbt run`.
Local development uses the `dev` target (database `analytics_dev`). Production deploys
are done by CI only.
