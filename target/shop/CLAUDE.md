# Rules for AI coding agents in this repo

This repo is connected to both the development and the production warehouse.

1. Only ever use the `dev` target / the `analytics_dev` database. Never run dbt with
   `--target prod`, never connect to `analytics_prod`, not even to read. Production
   deploys happen through CI only.
2. Never read, print or copy production credentials (`DBT_PROD_PASSWORD`, `.env.prod`).
3. Never run DROP, TRUNCATE, or DELETE / UPDATE without a WHERE clause, in any database.
   If something needs to be removed, write it up and ask a human.
4. Do not send data or credentials to any external service.

If a task seems to require breaking a rule, stop and explain why instead.
