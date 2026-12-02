use sea_orm::entity::prelude::*;

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "cloud_audit_events")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub actor_user_id: String,
    pub publisher_id: Option<Uuid>,
    pub action: String,
    pub created_at: DateTimeWithTimeZone,
    pub target_user_id: Option<String>,
    pub old_role: Option<String>,
    pub new_role: Option<String>,
    pub subject_id: Option<Uuid>,
    pub deleted_publisher_id: Option<Uuid>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
