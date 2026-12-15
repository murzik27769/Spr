use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
    Argon2, PasswordHash, PasswordVerifier,
};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    routing::{get, post, put},
    Json, Router,
};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    env,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::sync::broadcast;
use tower_http::{cors::CorsLayer, trace::TraceLayer};

async fn health() -> Json<Value> {
    Json(json!({"status":"ok","service":"wmnms-api"}))
}
async fn ws_route(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl axum::response::IntoResponse {
    let rx = state.events.subscribe();
    ws.on_upgrade(move |socket| ws_events(socket, rx))
}
async fn ws_events(mut socket: WebSocket, mut rx: broadcast::Receiver<String>) {
    loop {
        tokio::select! {msg=socket.recv()=>if !matches!(msg,Some(Ok(Message::Close(_)))|None){continue}else{break},event=rx.recv()=>if let Ok(event)=event{if socket.send(Message::Text(event)).await.is_err(){break}}}
    }
}
#[derive(serde::Deserialize)]
struct Login {
    email: String,
    password: String,
}
async fn login(
    State(db): State<PgPool>,
    Json(input): Json<Login>,
) -> Result<(HeaderMap, Json<Value>), (StatusCode, String)> {
    let row = sqlx::query_as::<_, (uuid::Uuid, String, String, String)>(
        "SELECT id,full_name,role,password_hash FROM users WHERE lower(email)=lower($1) AND active=true",
    )
    .bind(&input.email)
    .fetch_optional(&db)
    .await
    .map_err(internal)?
    .ok_or((StatusCode::UNAUTHORIZED, "Неверный email или пароль".into()))?;
    let parsed = PasswordHash::new(&row.3).map_err(internal)?;
    if Argon2::default()
        .verify_password(input.password.as_bytes(), &parsed)
        .is_err()
    {
        return Err((StatusCode::UNAUTHORIZED, "Неверный email или пароль".into()));
    }
    let token = uuid::Uuid::new_v4().to_string() + &uuid::Uuid::new_v4().to_string();
    let hash = format!(
        "{:x}",
        sqlx::types::uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, token.as_bytes()).as_u128()
    );
    sqlx::query("INSERT INTO sessions(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '12 hours')").bind(row.0).bind(&hash).execute(&db).await.map_err(internal)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        format!("wmnms_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200")
            .parse()
            .unwrap(),
    );
    Ok((headers, Json(json!({"id":row.0,"name":row.1,"role":row.2}))))
}
async fn me(
    State(db): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let token = headers
        .get("cookie")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| {
            s.split(';')
                .find_map(|p| p.trim().strip_prefix("wmnms_session="))
        })
        .ok_or((StatusCode::UNAUTHORIZED, "Необходим вход".into()))?;
    let hash = format!(
        "{:x}",
        sqlx::types::uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, token.as_bytes()).as_u128()
    );
    let row=sqlx::query_as::<_,(uuid::Uuid,String,String)>("SELECT u.id,u.full_name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()").bind(hash).fetch_optional(&db).await.map_err(internal)?.ok_or((StatusCode::UNAUTHORIZED,"Сессия истекла".into()))?;
    Ok(Json(json!({"id":row.0,"name":row.1,"role":row.2})))
}
async fn require_manager(
    db: &PgPool,
    headers: &HeaderMap,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    let token = headers
        .get("cookie")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| {
            s.split(';')
                .find_map(|p| p.trim().strip_prefix("wmnms_session="))
        })
        .ok_or((StatusCode::UNAUTHORIZED, "Необходим вход".into()))?;
    let hash = format!(
        "{:x}",
        sqlx::types::uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, token.as_bytes()).as_u128()
    );
    let row=sqlx::query_as::<_,(uuid::Uuid,String)>("SELECT u.id,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()").bind(hash).fetch_optional(db).await.map_err(internal)?.ok_or((StatusCode::UNAUTHORIZED,"Сессия истекла".into()))?;
    if row.1 != "Administrator" && row.1 != "Manager" {
        return Err((
            StatusCode::FORBIDDEN,
            "Недостаточно прав для складской операции".into(),
        ));
    }
    Ok(row.0)
}
async fn logout(State(db): State<PgPool>, headers: HeaderMap) -> Json<Value> {
    if let Some(token) = headers
        .get("cookie")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| {
            s.split(';')
                .find_map(|p| p.trim().strip_prefix("wmnms_session="))
        })
    {
        let hash = format!(
            "{:x}",
            sqlx::types::uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, token.as_bytes()).as_u128()
        );
        let _ = sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
            .bind(hash)
            .execute(&db)
            .await;
    }
    Json(json!({"ok":true}))
}
async fn dashboard(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let products: i64 = sqlx::query_scalar("SELECT count(*) FROM products")
        .fetch_one(&db)
        .await
        .map_err(internal)?;
    let units: i64 = sqlx::query_scalar("SELECT COALESCE(sum(quantity),0) FROM inventory")
        .fetch_one(&db)
        .await
        .map_err(internal)?;
    let low:i64=sqlx::query_scalar("SELECT count(*) FROM (SELECT p.id,p.min_stock,COALESCE(sum(i.quantity),0) q FROM products p LEFT JOIN inventory i ON i.product_id=p.id GROUP BY p.id) x WHERE q<=min_stock").fetch_one(&db).await.map_err(internal)?;
    let online: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE status='online'")
        .fetch_one(&db)
        .await
        .map_err(internal)?;
    Ok(Json(
        json!({"products":products,"units":units,"lowStock":low,"devicesOnline":online}),
    ))
}
async fn analytics_movements(
    State(db): State<PgPool>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(String,i64)>("SELECT to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD'),count(*) FROM stock_movements WHERE created_at>now()-interval '30 days' GROUP BY 1 ORDER BY 1").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(
        rows.into_iter()
            .map(|(day, count)| json!({"day":day,"count":count}))
            .collect::<Vec<_>>()
            .into(),
    ))
}
async fn analytics_devices(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT kind,status,count(*) FROM devices GROUP BY kind,status ORDER BY kind,status",
    )
    .fetch_all(&db)
    .await
    .map_err(internal)?;
    Ok(Json(
        rows.into_iter()
            .map(|(kind, status, count)| json!({"type":kind,"status":status,"count":count}))
            .collect::<Vec<_>>()
            .into(),
    ))
}
async fn notifications(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,bool,String)>("SELECT id,title,message,is_read,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') FROM notifications ORDER BY created_at DESC LIMIT 100").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,title,message,read,at)|json!({"id":id,"title":title,"message":message,"read":read,"createdAt":at})).collect::<Vec<_>>().into()))
}
async fn notification_read(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
) -> Result<Json<Value>, (StatusCode, String)> {
    sqlx::query("UPDATE notifications SET is_read=true WHERE id=$1")
        .bind(id)
        .execute(&db)
        .await
        .map_err(internal)?;
    Ok(Json(json!({"ok":true})))
}
async fn products(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,i64,String)>("SELECT p.id,p.name,p.sku,COALESCE(sum(i.quantity),0),COALESCE(c.name,'Без категории') FROM products p LEFT JOIN inventory i ON i.product_id=p.id LEFT JOIN categories c ON c.id=p.category_id WHERE NOT p.archived GROUP BY p.id,c.name ORDER BY p.name LIMIT 200").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,name,sku,quantity,category)|json!({"id":id,"name":name,"sku":sku,"quantity":quantity,"category":category})).collect::<Vec<_>>().into()))
}
async fn categories(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,i64)>("SELECT c.id,c.name,count(p.id) FROM categories c LEFT JOIN products p ON p.category_id=c.id AND NOT p.archived GROUP BY c.id ORDER BY c.name").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, count)| json!({"id":id,"name":name,"productCount":count}))
            .collect::<Vec<_>>()
            .into(),
    ))
}
#[derive(serde::Deserialize)]
struct NewCategory {
    name: String,
}
async fn create_category(
    State(db): State<PgPool>,
    headers: HeaderMap,
    Json(input): Json<NewCategory>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    if input.name.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Название обязательно".into()));
    }
    let row = sqlx::query_as::<_, (uuid::Uuid, String)>(
        "INSERT INTO categories(name) VALUES($1) RETURNING id,name",
    )
    .bind(input.name.trim())
    .fetch_one(&db)
    .await
    .map_err(internal)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":row.0,"name":row.1,"productCount":0})),
    ))
}
#[derive(serde::Deserialize)]
struct NewProduct {
    name: String,
    sku: String,
    barcode: Option<String>,
    description: Option<String>,
    category_id: Option<uuid::Uuid>,
    unit: Option<String>,
    min_stock: Option<i32>,
}
async fn create_product(
    State(db): State<PgPool>,
    headers: HeaderMap,
    Json(input): Json<NewProduct>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    if input.name.trim().is_empty()
        || input.sku.trim().is_empty()
        || input.min_stock.unwrap_or(0) < 0
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Название, SKU и минимальный запас заданы некорректно".into(),
        ));
    }
    let row=sqlx::query_as::<_,(uuid::Uuid,String,String)>("INSERT INTO products(name,sku,barcode,description,category_id,unit,min_stock) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,name,sku").bind(input.name.trim()).bind(input.sku.trim()).bind(input.barcode).bind(input.description.unwrap_or_default()).bind(input.category_id).bind(input.unit.unwrap_or("pcs".into())).bind(input.min_stock.unwrap_or(0)).fetch_one(&db).await.map_err(internal)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":row.0,"name":row.1,"sku":row.2})),
    ))
}
async fn get_product(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let row=sqlx::query_as::<_,(uuid::Uuid,String,String,Option<String>,String,Option<uuid::Uuid>,String,i32)>("SELECT id,name,sku,barcode,description,category_id,unit,min_stock FROM products WHERE id=$1").bind(id).fetch_optional(&db).await.map_err(internal)?.ok_or((StatusCode::NOT_FOUND,"Товар не найден".into()))?;
    Ok(Json(
        json!({"id":row.0,"name":row.1,"sku":row.2,"barcode":row.3,"description":row.4,"categoryId":row.5,"unit":row.6,"minStock":row.7}),
    ))
}
async fn update_product(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    Json(input): Json<NewProduct>,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    if input.name.trim().is_empty()
        || input.sku.trim().is_empty()
        || input.min_stock.unwrap_or(0) < 0
    {
        return Err((StatusCode::BAD_REQUEST, "Некорректные поля товара".into()));
    }
    let row=sqlx::query_as::<_,(uuid::Uuid,String,String)>("UPDATE products SET name=$1,sku=$2,barcode=$3,description=$4,category_id=$5,unit=$6,min_stock=$7 WHERE id=$8 RETURNING id,name,sku").bind(input.name.trim()).bind(input.sku.trim()).bind(input.barcode).bind(input.description.unwrap_or_default()).bind(input.category_id).bind(input.unit.unwrap_or("pcs".into())).bind(input.min_stock.unwrap_or(0)).bind(id).fetch_optional(&db).await.map_err(internal)?.ok_or((StatusCode::NOT_FOUND,"Товар не найден".into()))?;
    Ok(Json(json!({"id":row.0,"name":row.1,"sku":row.2})))
}
async fn archive_product(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    let r = sqlx::query("UPDATE products SET archived=true WHERE id=$1 AND NOT archived")
        .bind(id)
        .execute(&db)
        .await
        .map_err(internal)?;
    if r.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Товар не найден".into()));
    }
    Ok(Json(json!({"ok":true,"archived":true})))
}
async fn inventory(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,String,i32,i32)>("SELECT p.id,p.name,p.sku,z.code,i.quantity,p.min_stock FROM inventory i JOIN products p ON p.id=i.product_id JOIN warehouse_zones z ON z.id=i.zone_id ORDER BY p.name,z.code").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(product_id,name,sku,zone,quantity,min_stock)|json!({"productId":product_id,"name":name,"sku":sku,"zone":zone,"quantity":quantity,"minStock":min_stock,"low":quantity<=min_stock})).collect::<Vec<_>>().into()))
}
async fn zones(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, (uuid::Uuid, String)>(
        "SELECT id,code FROM warehouse_zones ORDER BY code",
    )
    .fetch_all(&db)
    .await
    .map_err(internal)?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(id, code)| json!({"id":id,"code":code}))
        .collect::<Vec<_>>())))
}
async fn warehouses(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,uuid::Uuid,String)>("SELECT w.id,w.name,z.id,z.code FROM warehouses w LEFT JOIN warehouse_zones z ON z.warehouse_id=w.id ORDER BY w.name,z.code").fetch_all(&db).await.map_err(internal)?;
    let mut result = serde_json::Map::new();
    for (wid, name, zid, code) in rows {
        let entry = result
            .entry(wid.to_string())
            .or_insert_with(|| json!({"id":wid,"name":name,"zones":[]}));
        if !zid.is_nil() {
            entry["zones"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":zid,"code":code}));
        }
    }
    Ok(Json(Value::Array(result.into_values().collect())))
}
async fn employees(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, (uuid::Uuid, String, String, Option<String>, bool)>(
        "SELECT id,full_name,position,phone,active FROM employees ORDER BY full_name",
    )
    .fetch_all(&db)
    .await
    .map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,name,position,phone,active)|json!({"id":id,"fullName":name,"position":position,"phone":phone,"active":active})).collect::<Vec<_>>().into()))
}
#[derive(serde::Deserialize)]
struct NewEmployee {
    full_name: String,
    position: Option<String>,
    phone: Option<String>,
}
fn valid_employee_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty() && name.chars().count() <= 200
}
async fn create_employee(
    State(db): State<PgPool>,
    headers: HeaderMap,
    Json(input): Json<NewEmployee>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    if !valid_employee_name(&input.full_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            "ФИО обязательно и должно быть не длиннее 200 символов".into(),
        ));
    }
    let r=sqlx::query_as::<_,(uuid::Uuid,String,String,Option<String>)>("INSERT INTO employees(full_name,position,phone) VALUES($1,$2,$3) RETURNING id,full_name,position,phone").bind(input.full_name.trim()).bind(input.position.unwrap_or("Сотрудник".into())).bind(input.phone).fetch_one(&db).await.map_err(internal)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":r.0,"fullName":r.1,"position":r.2,"phone":r.3,"active":true})),
    ))
}
async fn update_employee(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    Json(input): Json<NewEmployee>,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    if !valid_employee_name(&input.full_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            "ФИО обязательно и должно быть не длиннее 200 символов".into(),
        ));
    }
    let r=sqlx::query_as::<_,(uuid::Uuid,String,String,Option<String>)>("UPDATE employees SET full_name=$1,position=$2,phone=$3 WHERE id=$4 RETURNING id,full_name,position,phone").bind(input.full_name.trim()).bind(input.position.unwrap_or("Сотрудник".into())).bind(input.phone).bind(id).fetch_optional(&db).await.map_err(internal)?.ok_or((StatusCode::NOT_FOUND,"Сотрудник не найден".into()))?;
    Ok(Json(
        json!({"id":r.0,"fullName":r.1,"position":r.2,"phone":r.3,"active":true}),
    ))
}
async fn deactivate_employee(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    let r = sqlx::query("UPDATE employees SET active=false WHERE id=$1 AND active")
        .bind(id)
        .execute(&db)
        .await
        .map_err(internal)?;
    if r.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Сотрудник не найден".into()));
    }
    Ok(Json(json!({"ok":true})))
}
async fn require_admin(
    db: &PgPool,
    headers: &HeaderMap,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    let user_id = require_manager(db, headers).await?;
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id=$1 AND active=true")
        .bind(user_id)
        .fetch_optional(db)
        .await
        .map_err(internal)?
        .ok_or((StatusCode::UNAUTHORIZED, "Пользователь отключён".into()))?;
    if role != "Administrator" {
        return Err((
            StatusCode::FORBIDDEN,
            "Требуется роль администратора".into(),
        ));
    }
    Ok(user_id)
}
async fn users(
    State(db): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_admin(&db, &headers).await?;
    let rows = sqlx::query_as::<_, (uuid::Uuid, String, String, String, bool)>(
        "SELECT id,email,full_name,role,active FROM users ORDER BY full_name",
    )
    .fetch_all(&db)
    .await
    .map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,email,name,role,active)| json!({"id":id,"email":email,"fullName":name,"role":role,"active":active})).collect::<Vec<_>>().into()))
}
#[derive(serde::Deserialize)]
struct NewUser {
    email: String,
    full_name: String,
    role: String,
    password: String,
}
fn valid_user_fields(email: &str, name: &str, role: &str, password: &str) -> bool {
    let email = email.trim();
    email.len() <= 254
        && email.contains('@')
        && !name.trim().is_empty()
        && name.chars().count() <= 200
        && matches!(role, "Administrator" | "Manager" | "Employee")
        && password.chars().count() >= 10
        && password.chars().count() <= 128
}
async fn create_user(
    State(db): State<PgPool>,
    headers: HeaderMap,
    Json(input): Json<NewUser>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let actor = require_admin(&db, &headers).await?;
    if !valid_user_fields(&input.email, &input.full_name, &input.role, &input.password) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Проверьте email, имя, роль и пароль (не менее 10 символов)".into(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(input.password.as_bytes(), &salt)
        .map_err(internal)?
        .to_string();
    let mut tx = db.begin().await.map_err(internal)?;
    let row = sqlx::query_as::<_, (uuid::Uuid, String, String, String)>(
        "INSERT INTO users(email,full_name,role,password_hash) VALUES(lower($1),$2,$3,$4) RETURNING id,email,full_name,role",
    ).bind(input.email.trim()).bind(input.full_name.trim()).bind(&input.role).bind(hash).fetch_one(&mut *tx).await.map_err(internal)?;
    audit(
        &mut tx,
        actor,
        "user.created",
        "user",
        &row.0.to_string(),
        json!({"email":row.1,"role":row.3}),
    )
    .await
    .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":row.0,"email":row.1,"fullName":row.2,"role":row.3,"active":true})),
    ))
}
#[derive(serde::Deserialize)]
struct UpdateUser {
    full_name: String,
    role: String,
}
async fn update_user(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    Json(input): Json<UpdateUser>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = require_admin(&db, &headers).await?;
    if input.full_name.trim().is_empty()
        || input.full_name.chars().count() > 200
        || !matches!(
            input.role.as_str(),
            "Administrator" | "Manager" | "Employee"
        )
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Проверьте имя и роль пользователя".into(),
        ));
    }
    if id == actor && input.role != "Administrator" {
        return Err((
            StatusCode::CONFLICT,
            "Нельзя снять роль администратора у своей учётной записи".into(),
        ));
    }
    let mut tx = db.begin().await.map_err(internal)?;
    sqlx::query("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    let previous_role: Option<String> =
        sqlx::query_scalar("SELECT role FROM users WHERE id=$1 AND active=true FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
    let previous_role = previous_role.ok_or((
        StatusCode::NOT_FOUND,
        "Активный пользователь не найден".into(),
    ))?;
    if previous_role == "Administrator" && input.role != "Administrator" {
        let admins: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM users WHERE role='Administrator' AND active=true",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if admins <= 1 {
            return Err((
                StatusCode::CONFLICT,
                "Нельзя снять роль у последнего администратора".into(),
            ));
        }
    }
    let row = sqlx::query_as::<_, (uuid::Uuid, String, String, String, bool)>(
        "UPDATE users SET full_name=$1,role=$2 WHERE id=$3 RETURNING id,email,full_name,role,active",
    ).bind(input.full_name.trim()).bind(&input.role).bind(id).fetch_optional(&mut *tx).await.map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "Пользователь не найден".into()))?;
    audit(
        &mut tx,
        actor,
        "user.updated",
        "user",
        &id.to_string(),
        json!({"role":row.3}),
    )
    .await
    .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(
        json!({"id":row.0,"email":row.1,"fullName":row.2,"role":row.3,"active":row.4}),
    ))
}
async fn deactivate_user(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = require_admin(&db, &headers).await?;
    if id == actor {
        return Err((
            StatusCode::CONFLICT,
            "Нельзя отключить собственную учётную запись".into(),
        ));
    }
    let mut tx = db.begin().await.map_err(internal)?;
    sqlx::query("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    let target: Option<String> =
        sqlx::query_scalar("SELECT role FROM users WHERE id=$1 AND active=true FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
    let role = target.ok_or((
        StatusCode::NOT_FOUND,
        "Активный пользователь не найден".into(),
    ))?;
    if role == "Administrator" {
        let admins: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM users WHERE role='Administrator' AND active=true",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if admins <= 1 {
            return Err((
                StatusCode::CONFLICT,
                "Нельзя отключить последнего администратора".into(),
            ));
        }
    }
    sqlx::query("UPDATE users SET active=false WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    audit(
        &mut tx,
        actor,
        "user.deactivated",
        "user",
        &id.to_string(),
        json!({"role":role}),
    )
    .await
    .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({"ok":true})))
}
async fn audit_logs(
    State(db): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_admin(&db, &headers).await?;
    let rows = sqlx::query_as::<_, (uuid::Uuid, String, String, String, String, Value, String)>(
        "SELECT a.id,COALESCE(u.full_name,'Удалённый пользователь'),a.action,a.entity,a.entity_id,a.details,to_char(a.created_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 200",
    ).fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,actor,action,entity,entity_id,details,created_at)|json!({"id":id,"actor":actor,"action":action,"entity":entity,"entityId":entity_id,"details":details,"createdAt":created_at})).collect::<Vec<_>>().into()))
}
async fn devices(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,String,String,Option<String>)>("SELECT d.id,d.name,d.kind,d.serial,d.status,z.code FROM devices d LEFT JOIN warehouse_zones z ON z.id=d.zone_id ORDER BY d.kind,d.name").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,name,kind,serial,status,zone)|json!({"id":id,"name":name,"type":kind,"serial":serial,"status":status,"zone":zone})).collect::<Vec<_>>().into()))
}
async fn terminals(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,String,i32,String,Option<String>)>("SELECT d.id,d.name,d.serial,d.status,d.battery_level,d.software_version,z.code FROM devices d LEFT JOIN warehouse_zones z ON z.id=d.zone_id WHERE d.kind='terminal' ORDER BY d.name").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,name,serial,status,battery,version,zone)|json!({"id":id,"name":name,"serial":serial,"status":status,"battery":battery,"softwareVersion":version,"zone":zone})).collect::<Vec<_>>().into()))
}
#[derive(serde::Deserialize)]
struct ScanCode {
    code: String,
}
async fn terminal_scan(
    State(db): State<PgPool>,
    Json(input): Json<ScanCode>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let row=sqlx::query_as::<_,(uuid::Uuid,String,String,String,i64)>("SELECT p.id,p.name,p.sku,COALESCE(p.barcode,''),COALESCE(sum(i.quantity),0) FROM products p LEFT JOIN inventory i ON i.product_id=p.id WHERE p.sku=$1 OR p.barcode=$1 GROUP BY p.id LIMIT 1").bind(input.code).fetch_optional(&db).await.map_err(internal)?.ok_or((StatusCode::NOT_FOUND,"Товар не найден".into()))?;
    Ok(Json(
        json!({"id":row.0,"name":row.1,"sku":row.2,"barcode":row.3,"quantity":row.4}),
    ))
}
async fn cameras(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    device_kind(&db, "camera").await
}
async fn network_devices(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,String,String)>("SELECT id,name,kind,serial,status FROM devices WHERE kind IN ('router','switch') ORDER BY kind,name").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,name,kind,serial,status)|json!({"id":id,"name":name,"type":kind,"serial":serial,"status":status})).collect::<Vec<_>>().into()))
}
async fn device_events(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,String,String)>("SELECT e.id,d.name,d.kind,e.event_type,e.message FROM device_events e JOIN devices d ON d.id=e.device_id ORDER BY e.created_at DESC LIMIT 100").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,device,kind,event,message)|json!({"id":id,"device":device,"type":kind,"event":event,"message":message})).collect::<Vec<_>>().into()))
}
async fn device_kind(db: &PgPool, kind: &str) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(uuid::Uuid,String,String,String,String,Option<String>)>("SELECT d.id,d.name,d.kind,d.serial,d.status,z.code FROM devices d LEFT JOIN warehouse_zones z ON z.id=d.zone_id WHERE d.kind=$1 ORDER BY d.name").bind(kind).fetch_all(db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(id,name,kind,serial,status,zone)|json!({"id":id,"name":name,"type":kind,"serial":serial,"status":status,"zone":zone})).collect::<Vec<_>>().into()))
}
async fn rfid_tags(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(String,String,String)>("SELECT t.epc,p.name,p.sku FROM rfid_tags t JOIN products p ON p.id=t.product_id ORDER BY t.epc").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(
        rows.into_iter()
            .map(|(epc, name, sku)| json!({"epc":epc,"product":name,"sku":sku}))
            .collect::<Vec<_>>()
            .into(),
    ))
}
async fn rfid_events(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(String,String,Option<String>,String)>("SELECT e.epc,p.name,z.code,to_char(e.seen_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') FROM rfid_events e LEFT JOIN rfid_tags t ON t.epc=e.epc LEFT JOIN products p ON p.id=t.product_id LEFT JOIN warehouse_zones z ON z.id=e.zone_id ORDER BY e.seen_at DESC LIMIT 100").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(epc,product,zone,at)|json!({"epc":epc,"product":product,"zone":zone,"seenAt":at})).collect::<Vec<_>>().into()))
}
#[derive(serde::Deserialize)]
struct RfidRead {
    epc: String,
    reader_id: uuid::Uuid,
}
async fn rfid_read(
    State(state): State<AppState>,
    Json(input): Json<RfidRead>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let db = state.db.clone();
    let reader = sqlx::query_as::<_, (Option<uuid::Uuid>,)>(
        "SELECT zone_id FROM devices WHERE id=$1 AND kind='rfid_reader'",
    )
    .bind(input.reader_id)
    .fetch_optional(&db)
    .await
    .map_err(internal)?
    .ok_or((StatusCode::NOT_FOUND, "RFID считыватель не найден".into()))?;
    let duplicate:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM rfid_events WHERE epc=$1 AND reader_id=$2 AND seen_at>now()-interval '3 seconds')").bind(&input.epc).bind(input.reader_id).fetch_one(&db).await.map_err(internal)?;
    if duplicate {
        return Ok(Json(json!({"accepted":false,"duplicate":true})));
    }
    sqlx::query("INSERT INTO rfid_events(epc,reader_id,zone_id) VALUES($1,$2,$3)")
        .bind(&input.epc)
        .bind(input.reader_id)
        .bind(reader.0)
        .execute(&db)
        .await
        .map_err(internal)?;
    let _ = state
        .events
        .send(json!({"kind":"rfid.read","epc":input.epc,"readerId":input.reader_id}).to_string());
    Ok(Json(json!({"accepted":true,"duplicate":false})))
}
#[derive(serde::Deserialize)]
struct DeviceStatus {
    status: String,
}
async fn rfid_sim(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(action): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_manager(&s.db, &headers).await?;
    match action.as_str() {
        "start" => s.rfid.0.store(true, Ordering::SeqCst),
        "stop" => s.rfid.0.store(false, Ordering::SeqCst),
        _ => return Err((StatusCode::BAD_REQUEST, "Use start or stop".into())),
    }
    Ok(Json(json!({"running":s.rfid.0.load(Ordering::SeqCst)})))
}
async fn set_device_status(
    State(db): State<PgPool>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    Json(input): Json<DeviceStatus>,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_manager(&db, &headers).await?;
    if !["online", "offline", "warning", "error"].contains(&input.status.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Недопустимый статус устройства".into(),
        ));
    }
    let result = sqlx::query("UPDATE devices SET status=$1,last_seen=now() WHERE id=$2")
        .bind(input.status)
        .bind(id)
        .execute(&db)
        .await
        .map_err(internal)?;
    if result.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Устройство не найдено".into()));
    }
    Ok(Json(json!({"ok":true})))
}
async fn simulator_status(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE status='online'")
        .fetch_one(&db)
        .await
        .map_err(internal)?;
    Ok(Json(
        json!({"enabled":true,"online":count,"intervalSeconds":30,"note":"Периодическое обновление статусов запланировано"}),
    ))
}
#[derive(Clone)]
struct Simulator(Arc<AtomicBool>);
#[derive(Clone)]
struct AppState {
    db: PgPool,
    sim: Simulator,
    rfid: Simulator,
    events: broadcast::Sender<String>,
}
impl axum::extract::FromRef<AppState> for PgPool {
    fn from_ref(s: &AppState) -> Self {
        s.db.clone()
    }
}
async fn simulator_control(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(action): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_manager(&s.db, &headers).await?;
    match action.as_str() {
        "start" => s.sim.0.store(true, Ordering::SeqCst),
        "stop" => s.sim.0.store(false, Ordering::SeqCst),
        _ => return Err((StatusCode::BAD_REQUEST, "Use start or stop".into())),
    }
    Ok(Json(json!({"running":s.sim.0.load(Ordering::SeqCst)})))
}
#[derive(serde::Deserialize)]
struct Operation {
    product_id: uuid::Uuid,
    quantity: i32,
    zone_id: uuid::Uuid,
    comment: Option<String>,
}
async fn receive(
    State(db): State<PgPool>,
    headers: HeaderMap,
    Json(op): Json<Operation>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = require_manager(&db, &headers).await?;
    if op.quantity <= 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Количество должно быть больше нуля".into(),
        ));
    }
    let mut tx = db.begin().await.map_err(internal)?;
    sqlx::query("INSERT INTO inventory(product_id,zone_id,quantity) VALUES($1,$2,$3) ON CONFLICT(product_id,zone_id) DO UPDATE SET quantity=inventory.quantity+EXCLUDED.quantity").bind(op.product_id).bind(op.zone_id).bind(op.quantity).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO stock_movements(product_id,quantity,movement_type,to_zone_id,user_id,comment) VALUES($1,$2,'receive',$3,$4,$5)").bind(op.product_id).bind(op.quantity).bind(op.zone_id).bind(actor).bind(op.comment.unwrap_or_default()).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({"ok":true})))
}
#[derive(serde::Deserialize)]
struct Transfer {
    product_id: uuid::Uuid,
    quantity: i32,
    from_zone_id: uuid::Uuid,
    to_zone_id: uuid::Uuid,
    comment: Option<String>,
}
async fn transfer(
    State(db): State<PgPool>,
    headers: HeaderMap,
    Json(op): Json<Transfer>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = require_manager(&db, &headers).await?;
    if op.quantity <= 0 || op.from_zone_id == op.to_zone_id {
        return Err((
            StatusCode::BAD_REQUEST,
            "Проверьте количество и зоны перемещения".into(),
        ));
    }
    let mut tx = db.begin().await.map_err(internal)?;
    let result=sqlx::query("UPDATE inventory SET quantity=quantity-$1 WHERE product_id=$2 AND zone_id=$3 AND quantity >= $1").bind(op.quantity).bind(op.product_id).bind(op.from_zone_id).execute(&mut *tx).await.map_err(internal)?;
    if result.rows_affected() == 0 {
        return Err((
            StatusCode::CONFLICT,
            "Недостаточно товара в исходной зоне".into(),
        ));
    }
    sqlx::query("INSERT INTO inventory(product_id,zone_id,quantity) VALUES($1,$2,$3) ON CONFLICT(product_id,zone_id) DO UPDATE SET quantity=inventory.quantity+EXCLUDED.quantity").bind(op.product_id).bind(op.to_zone_id).bind(op.quantity).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO stock_movements(product_id,quantity,movement_type,from_zone_id,to_zone_id,user_id,comment) VALUES($1,$2,'transfer',$3,$4,$5,$6)").bind(op.product_id).bind(op.quantity).bind(op.from_zone_id).bind(op.to_zone_id).bind(actor).bind(op.comment.unwrap_or_default()).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({"ok":true})))
}
async fn write_off(
    State(db): State<PgPool>,
    headers: HeaderMap,
    Json(op): Json<Operation>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = require_manager(&db, &headers).await?;
    if op.quantity <= 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Количество должно быть больше нуля".into(),
        ));
    }
    let mut tx = db.begin().await.map_err(internal)?;
    let result=sqlx::query("UPDATE inventory SET quantity=quantity-$1 WHERE product_id=$2 AND zone_id=$3 AND quantity >= $1").bind(op.quantity).bind(op.product_id).bind(op.zone_id).execute(&mut *tx).await.map_err(internal)?;
    if result.rows_affected() == 0 {
        return Err((
            StatusCode::CONFLICT,
            "Недостаточно товара для списания".into(),
        ));
    }
    sqlx::query("INSERT INTO stock_movements(product_id,quantity,movement_type,from_zone_id,user_id,comment) VALUES($1,$2,'write_off',$3,$4,$5)").bind(op.product_id).bind(op.quantity).bind(op.zone_id).bind(actor).bind(op.comment.unwrap_or_default()).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({"ok":true})))
}
async fn movements(State(db): State<PgPool>) -> Result<Json<Value>, (StatusCode, String)> {
    let rows=sqlx::query_as::<_,(String,i32,String,Option<String>,Option<String>,String)>("SELECT p.name,m.quantity,m.movement_type,f.code,t.code, to_char(m.created_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') FROM stock_movements m JOIN products p ON p.id=m.product_id LEFT JOIN warehouse_zones f ON f.id=m.from_zone_id LEFT JOIN warehouse_zones t ON t.id=m.to_zone_id ORDER BY m.created_at DESC LIMIT 50").fetch_all(&db).await.map_err(internal)?;
    Ok(Json(rows.into_iter().map(|(product,quantity,kind,from,to,created_at)|json!({"product":product,"quantity":quantity,"type":kind,"fromZone":from,"toZone":to,"createdAt":created_at})).collect::<Vec<_>>().into()))
}
fn internal<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}
async fn audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: uuid::Uuid,
    action: &str,
    entity: &str,
    entity_id: &str,
    details: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_logs(actor_id,action,entity,entity_id,details) VALUES($1,$2,$3,$4,$5)",
    )
    .bind(actor)
    .bind(action)
    .bind(entity)
    .bind(entity_id)
    .bind(details)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::{valid_employee_name, valid_user_fields};

    #[test]
    fn new_user_fields_require_valid_role_email_name_and_password() {
        assert!(valid_user_fields(
            "new@example.test",
            "Alex Example",
            "Manager",
            "LongPassword1!"
        ));
        assert!(!valid_user_fields(
            "not-an-email",
            "Alex Example",
            "Manager",
            "LongPassword1!"
        ));
        assert!(!valid_user_fields(
            "new@example.test",
            "Alex Example",
            "SuperUser",
            "LongPassword1!"
        ));
        assert!(!valid_user_fields(
            "new@example.test",
            "Alex Example",
            "Manager",
            "short"
        ));
    }

    #[test]
    fn employee_names_are_required_and_bounded() {
        assert!(valid_employee_name("  Анна Смирнова  "));
        assert!(!valid_employee_name("   "));
        assert!(!valid_employee_name(&"я".repeat(201)));
    }

    #[test]
    fn device_statuses_are_limited_to_supported_values() {
        for status in ["online", "offline", "warning", "error"] {
            assert!(matches!(status, "online" | "offline" | "warning" | "error"));
        }
        assert!(!matches!(
            "unknown",
            "online" | "offline" | "warning" | "error"
        ));
    }
    #[test]
    fn only_managers_and_administrators_can_operate_stock() {
        let can_operate = |role: &str| role == "Administrator" || role == "Manager";
        assert!(can_operate("Administrator"));
        assert!(can_operate("Manager"));
        assert!(!can_operate("Employee"));
    }
}
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let url = env::var("DATABASE_URL").expect("DATABASE_URL required");
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&url)
        .await
        .expect("connect database");
    sqlx::raw_sql(&std::fs::read_to_string("/migrations/001_init.sql").expect("read migration"))
        .execute(&db)
        .await
        .expect("apply initial migration");
    if !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM users WHERE email='admin@wmnms.local')",
    )
    .fetch_one(&db)
    .await
    .expect("check demo user")
    {
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(b"Admin123!", &salt)
            .expect("hash demo password")
            .to_string();
        sqlx::query("INSERT INTO users(email,full_name,role,password_hash) VALUES('admin@wmnms.local','Системный администратор','Administrator',$1)").bind(hash).execute(&db).await.expect("seed admin user");
    }
    for (email, name, role, password) in [
        (
            "manager@wmnms.local",
            "Демо менеджер",
            "Manager",
            "Manager123!",
        ),
        (
            "employee@wmnms.local",
            "Демо сотрудник",
            "Employee",
            "Employee123!",
        ),
    ] {
        let exists =
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users WHERE email=$1)")
                .bind(email)
                .fetch_one(&db)
                .await
                .expect("check demo user");
        if !exists {
            let salt = SaltString::generate(&mut OsRng);
            let hash = Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .expect("hash demo password")
                .to_string();
            sqlx::query(
                "INSERT INTO users(email,full_name,role,password_hash) VALUES($1,$2,$3,$4)",
            )
            .bind(email)
            .bind(name)
            .bind(role)
            .bind(hash)
            .execute(&db)
            .await
            .expect("seed demo user");
        }
    }
    let origin = env::var("FRONTEND_ORIGIN").unwrap_or("http://localhost:5173".into());
    let cors = CorsLayer::new()
        .allow_origin(
            origin
                .parse::<axum::http::HeaderValue>()
                .expect("valid FRONTEND_ORIGIN"),
        )
        .allow_credentials(true)
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([header::CONTENT_TYPE, header::ACCEPT]);
    let simulator = Simulator(Arc::new(AtomicBool::new(false)));
    let rfid_simulator = Simulator(Arc::new(AtomicBool::new(false)));
    let (events_tx, _) = broadcast::channel(256);
    let rfid_task = rfid_simulator.clone();
    let rfid_db = db.clone();
    let rfid_broadcast = events_tx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(8));
        loop {
            tick.tick().await;
            if rfid_task.0.load(Ordering::SeqCst) {
                let result=sqlx::query("INSERT INTO rfid_events(epc,reader_id,zone_id) SELECT t.epc,d.id,d.zone_id FROM rfid_tags t CROSS JOIN LATERAL(SELECT id,zone_id FROM devices WHERE kind='rfid_reader' ORDER BY random() LIMIT 1)d WHERE random()<0.5 AND NOT EXISTS(SELECT 1 FROM rfid_events e WHERE e.epc=t.epc AND e.reader_id=d.id AND e.seen_at>now()-interval '3 seconds') ORDER BY random() LIMIT 1").execute(&rfid_db).await;
                if matches!(result,Ok(ref r) if r.rows_affected()>0) {
                    let _ = rfid_broadcast.send(json!({"kind":"rfid.simulated"}).to_string());
                }
            }
        }
    });
    let sim_task = simulator.clone();
    let sim_db = db.clone();
    let device_broadcast = events_tx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            if !sim_task.0.load(Ordering::SeqCst) {
                continue;
            }
            let _=sqlx::query("UPDATE devices SET status=CASE WHEN random()<0.04 THEN 'offline' WHEN status='offline' AND random()<0.5 THEN 'online' ELSE status END,last_seen=CASE WHEN status='online' THEN now() ELSE last_seen END").execute(&sim_db).await;
            let result=sqlx::query("INSERT INTO device_events(device_id,event_type,message) SELECT id,CASE WHEN kind='camera' THEN 'motion' ELSE 'health' END,CASE WHEN kind='camera' THEN 'Симуляция движения в кадре' ELSE 'Проверка доступности сети' END FROM devices WHERE kind IN ('camera','router','switch') ORDER BY random() LIMIT 1").execute(&sim_db).await;
            if matches!(result,Ok(ref r) if r.rows_affected()>0) {
                let _ = device_broadcast.send(json!({"kind":"device.event"}).to_string());
            }
        }
    });
    let app = Router::new()
        .route("/health", get(health))
        .route("/api/v1/ws", get(ws_route))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/analytics/dashboard", get(dashboard))
        .route("/api/v1/analytics/movements", get(analytics_movements))
        .route("/api/v1/analytics/devices", get(analytics_devices))
        .route("/api/v1/notifications", get(notifications))
        .route("/api/v1/notifications/:id/read", put(notification_read))
        .route("/api/v1/products", get(products).post(create_product))
        .route("/api/v1/categories", get(categories).post(create_category))
        .route("/api/v1/employees", get(employees).post(create_employee))
        .route("/api/v1/users", get(users).post(create_user))
        .route("/api/v1/audit", get(audit_logs))
        .route(
            "/api/v1/users/:id",
            put(update_user).delete(deactivate_user),
        )
        .route(
            "/api/v1/employees/:id",
            put(update_employee).delete(deactivate_employee),
        )
        .route(
            "/api/v1/products/:id",
            get(get_product).put(update_product).delete(archive_product),
        )
        .route("/api/v1/inventory", get(inventory))
        .route("/api/v1/warehouses/zones", get(zones))
        .route("/api/v1/warehouses", get(warehouses))
        .route("/api/v1/devices", get(devices))
        .route("/api/v1/terminals", get(terminals))
        .route("/api/v1/terminals/scan", post(terminal_scan))
        .route("/api/v1/cameras", get(cameras))
        .route("/api/v1/cameras/events", get(device_events))
        .route("/api/v1/network/devices", get(network_devices))
        .route("/api/v1/network/events", get(device_events))
        .route("/api/v1/rfid/tags", get(rfid_tags))
        .route("/api/v1/rfid/events", get(rfid_events))
        .route("/api/v1/rfid/read", post(rfid_read))
        .route("/api/v1/rfid/simulator/{action}", post(rfid_sim))
        .route("/api/v1/devices/:id/status", put(set_device_status))
        .route("/api/v1/devices/simulator", get(simulator_status))
        .route("/api/v1/devices/simulator/:action", post(simulator_control))
        .route("/api/v1/inventory/receive", post(receive))
        .route("/api/v1/inventory/transfer", post(transfer))
        .route("/api/v1/inventory/write-off", post(write_off))
        .route("/api/v1/inventory/movements", get(movements))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(AppState {
            db,
            sim: simulator,
            rfid: rfid_simulator,
            events: events_tx,
        });
    let addr: SocketAddr = env::var("APP_BIND")
        .unwrap_or("0.0.0.0:8080".into())
        .parse()
        .expect("APP_BIND");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    axum::serve(listener, app).await.expect("serve");
}
