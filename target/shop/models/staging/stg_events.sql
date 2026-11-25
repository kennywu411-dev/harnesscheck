select event_id, customer_id, event_ts, event_type
from {{ source('raw', 'events') }}
