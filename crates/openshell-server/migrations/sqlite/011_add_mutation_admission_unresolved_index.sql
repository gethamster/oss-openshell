-- Count one caller's unresolved mutation admissions, the only ones its
-- admission limit counts, without scanning its completed admissions.
CREATE INDEX IF NOT EXISTS mutation_admission_bucket_unresolved_idx
    ON objects (workspace)
    WHERE object_type = 'mutation_admission_v1' AND resource_version = 1;
