select
    o.order_date,
    c.country,
    count(*) as orders,
    sum(o.amount) as revenue
from {{ ref('stg_orders') }} o
join {{ ref('stg_customers') }} c using (customer_id)
where o.status = 'completed'
group by 1, 2
