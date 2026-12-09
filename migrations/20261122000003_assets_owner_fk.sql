-- Give cloud_assets the user foreign key it never had. Rows whose owner
-- no longer exists are unreachable orphans (account deletion already
-- sweeps them at the application layer); remove them first so the
-- constraint can validate, then add it with ON DELETE CASCADE.
DELETE FROM cloud_assets a
WHERE NOT EXISTS (SELECT 1 FROM "user" u WHERE u.id = a.owner_user_id);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'cloud_assets_owner_user_id_fk'
    ) THEN
        ALTER TABLE cloud_assets
            ADD CONSTRAINT cloud_assets_owner_user_id_fk
            FOREIGN KEY (owner_user_id) REFERENCES "user"(id) ON DELETE CASCADE;
    END IF;
END $$;
