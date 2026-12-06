# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_12_03_074848) do
  create_table "active_storage_attachments", force: :cascade do |t|
    t.string "name", null: false
    t.string "record_type", null: false
    t.bigint "record_id", null: false
    t.bigint "blob_id", null: false
    t.datetime "created_at", null: false
    t.index ["blob_id"], name: "index_active_storage_attachments_on_blob_id"
    t.index ["record_type", "record_id", "name", "blob_id"], name: "index_active_storage_attachments_uniqueness", unique: true
  end

  create_table "active_storage_blobs", force: :cascade do |t|
    t.string "key", null: false
    t.string "filename", null: false
    t.string "content_type"
    t.text "metadata"
    t.string "service_name", null: false
    t.bigint "byte_size", null: false
    t.string "checksum"
    t.datetime "created_at", null: false
    t.index ["key"], name: "index_active_storage_blobs_on_key", unique: true
  end

  create_table "active_storage_variant_records", force: :cascade do |t|
    t.bigint "blob_id", null: false
    t.string "variation_digest", null: false
    t.index ["blob_id", "variation_digest"], name: "index_active_storage_variant_records_uniqueness", unique: true
  end

  create_table "dotted_line_audit_events", force: :cascade do |t|
    t.integer "signature_request_id", null: false
    t.integer "signer_id"
    t.integer "sequence_number", null: false
    t.string "event_type", null: false
    t.datetime "occurred_at", null: false
    t.string "actor_email"
    t.string "ip_address"
    t.string "user_agent"
    t.string "original_sha256"
    t.json "payload", default: {}, null: false
    t.string "previous_event_hash", null: false
    t.string "event_hash", null: false
    t.datetime "created_at", null: false
    t.index ["event_hash"], name: "index_dotted_line_audit_events_on_event_hash", unique: true
    t.index ["signature_request_id", "sequence_number"], name: "idx_dotted_line_audit_events_request_seq", unique: true
    t.index ["signature_request_id"], name: "index_dotted_line_audit_events_on_signature_request_id"
    t.index ["signer_id"], name: "index_dotted_line_audit_events_on_signer_id"
  end

  create_table "dotted_line_evidence_artifacts", force: :cascade do |t|
    t.integer "signature_request_id", null: false
    t.string "label", null: false
    t.string "kind", default: "other", null: false
    t.string "filename", null: false
    t.string "content_type", null: false
    t.bigint "byte_size", null: false
    t.string "sha256", null: false
    t.string "uploaded_by_email"
    t.text "notes"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["signature_request_id"], name: "index_dotted_line_evidence_artifacts_on_signature_request_id"
  end

  create_table "dotted_line_fields", force: :cascade do |t|
    t.integer "signature_request_id"
    t.integer "template_id"
    t.integer "signer_id"
    t.string "role"
    t.string "field_type", null: false
    t.string "label"
    t.boolean "required", default: true, null: false
    t.integer "page", default: 1, null: false
    t.float "x", null: false
    t.float "y", null: false
    t.float "width", null: false
    t.float "height", null: false
    t.text "value"
    t.text "signature_data"
    t.datetime "filled_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["signature_request_id", "page"], name: "index_dotted_line_fields_on_signature_request_id_and_page"
    t.index ["signature_request_id"], name: "index_dotted_line_fields_on_signature_request_id"
    t.index ["signer_id"], name: "index_dotted_line_fields_on_signer_id"
    t.index ["template_id", "page"], name: "index_dotted_line_fields_on_template_id_and_page"
    t.index ["template_id"], name: "index_dotted_line_fields_on_template_id"
  end

  create_table "dotted_line_key_audit_events", force: :cascade do |t|
    t.integer "signing_key_id", null: false
    t.integer "sequence_number", null: false
    t.string "event_type", null: false
    t.datetime "occurred_at", null: false
    t.string "actor_email"
    t.string "ip_address"
    t.string "user_agent"
    t.string "key_fingerprint_sha256", null: false
    t.json "payload", default: {}, null: false
    t.string "previous_event_hash", null: false
    t.string "event_hash", null: false
    t.datetime "created_at", null: false
    t.index ["event_hash"], name: "index_dotted_line_key_audit_events_on_event_hash", unique: true
    t.index ["signing_key_id", "sequence_number"], name: "idx_dotted_line_key_audit_events_key_seq", unique: true
    t.index ["signing_key_id"], name: "index_dotted_line_key_audit_events_on_signing_key_id"
  end

  create_table "dotted_line_key_signatures", force: :cascade do |t|
    t.integer "signature_request_id", null: false
    t.integer "signer_id"
    t.integer "signing_key_id", null: false
    t.string "algorithm", null: false
    t.text "payload_json", null: false
    t.string "payload_sha256", null: false
    t.text "signature_base64", null: false
    t.string "signature_sha256", null: false
    t.text "authenticator_data_base64"
    t.text "client_data_json"
    t.datetime "signed_at", null: false
    t.binary "tsa_token"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.string "role", default: "signer", null: false
    t.string "hybrid_group"
    t.index ["hybrid_group"], name: "index_dotted_line_key_signatures_on_hybrid_group"
    t.index ["signature_request_id"], name: "index_dotted_line_key_signatures_on_signature_request_id"
    t.index ["signer_id"], name: "index_dotted_line_key_signatures_on_signer_id"
    t.index ["signing_key_id"], name: "index_dotted_line_key_signatures_on_signing_key_id"
  end

  create_table "dotted_line_saved_signatures", force: :cascade do |t|
    t.string "owner_email", null: false
    t.string "label", null: false
    t.string "kind", default: "signature", null: false
    t.text "signature_data"
    t.string "text_value"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["owner_email"], name: "index_dotted_line_saved_signatures_on_owner_email"
  end

  create_table "dotted_line_signature_requests", force: :cascade do |t|
    t.string "title", null: false
    t.text "message"
    t.integer "template_id"
    t.string "signable_type"
    t.integer "signable_id"
    t.string "status", default: "draft", null: false
    t.string "original_sha256"
    t.string "signed_sha256"
    t.string "audit_chain_head_sha256"
    t.binary "tsa_token"
    t.datetime "sent_at"
    t.datetime "completed_at"
    t.datetime "declined_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.text "package_manifest_json"
    t.string "package_manifest_sha256"
    t.string "package_merkle_root"
    t.index ["signable_type", "signable_id"], name: "index_dotted_line_signature_requests_on_signable"
    t.index ["status"], name: "index_dotted_line_signature_requests_on_status"
    t.index ["template_id"], name: "index_dotted_line_signature_requests_on_template_id"
  end

  create_table "dotted_line_signers", force: :cascade do |t|
    t.integer "signature_request_id", null: false
    t.string "name", null: false
    t.string "email", null: false
    t.string "role", default: "Signer", null: false
    t.integer "signing_order", default: 1, null: false
    t.string "status", default: "pending", null: false
    t.string "auth_mode", default: "email_link", null: false
    t.string "token_digest"
    t.string "otp_code_digest"
    t.datetime "otp_sent_at"
    t.datetime "otp_verified_at"
    t.integer "otp_attempts", default: 0, null: false
    t.datetime "notified_at"
    t.datetime "consented_at"
    t.datetime "signed_at"
    t.datetime "declined_at"
    t.text "decline_reason"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.string "phone_number"
    t.datetime "auth_verified_at"
    t.json "auth_metadata", default: {}, null: false
    t.string "auth_challenge_nonce"
    t.datetime "auth_challenge_issued_at"
    t.index ["signature_request_id", "email"], name: "index_dotted_line_signers_on_signature_request_id_and_email", unique: true
    t.index ["signature_request_id", "signing_order"], name: "idx_dotted_line_signers_request_order"
    t.index ["signature_request_id"], name: "index_dotted_line_signers_on_signature_request_id"
    t.index ["token_digest"], name: "index_dotted_line_signers_on_token_digest", unique: true, where: "token_digest IS NOT NULL"
  end

  create_table "dotted_line_signing_keys", force: :cascade do |t|
    t.string "owner_email", null: false
    t.string "owner_name", null: false
    t.string "owner_type"
    t.integer "owner_id"
    t.string "label", null: false
    t.string "key_type", null: false
    t.text "public_key_pem", null: false
    t.text "certificate_pem"
    t.string "credential_id"
    t.string "fingerprint_sha256", null: false
    t.string "status", default: "active", null: false
    t.integer "replaced_by_key_id"
    t.datetime "revoked_at"
    t.datetime "revocation_recorded_at"
    t.string "revocation_reason"
    t.text "revocation_notes"
    t.string "revoked_by_email"
    t.string "audit_chain_head_sha256"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["credential_id"], name: "index_dotted_line_signing_keys_on_credential_id", unique: true, where: "credential_id IS NOT NULL"
    t.index ["fingerprint_sha256"], name: "index_dotted_line_signing_keys_on_fingerprint_sha256", unique: true
    t.index ["owner_email"], name: "index_dotted_line_signing_keys_on_owner_email"
    t.index ["owner_type", "owner_id"], name: "index_dotted_line_signing_keys_on_owner"
    t.index ["replaced_by_key_id"], name: "index_dotted_line_signing_keys_on_replaced_by_key_id"
    t.index ["status"], name: "index_dotted_line_signing_keys_on_status"
  end

  create_table "dotted_line_templates", force: :cascade do |t|
    t.string "title", null: false
    t.text "description"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
  end

  add_foreign_key "active_storage_attachments", "active_storage_blobs", column: "blob_id"
  add_foreign_key "active_storage_variant_records", "active_storage_blobs", column: "blob_id"
  add_foreign_key "dotted_line_audit_events", "dotted_line_signature_requests", column: "signature_request_id"
  add_foreign_key "dotted_line_audit_events", "dotted_line_signers", column: "signer_id"
  add_foreign_key "dotted_line_evidence_artifacts", "dotted_line_signature_requests", column: "signature_request_id"
  add_foreign_key "dotted_line_fields", "dotted_line_signature_requests", column: "signature_request_id"
  add_foreign_key "dotted_line_fields", "dotted_line_signers", column: "signer_id"
  add_foreign_key "dotted_line_fields", "dotted_line_templates", column: "template_id"
  add_foreign_key "dotted_line_key_audit_events", "dotted_line_signing_keys", column: "signing_key_id"
  add_foreign_key "dotted_line_key_signatures", "dotted_line_signature_requests", column: "signature_request_id"
  add_foreign_key "dotted_line_key_signatures", "dotted_line_signers", column: "signer_id"
  add_foreign_key "dotted_line_key_signatures", "dotted_line_signing_keys", column: "signing_key_id"
  add_foreign_key "dotted_line_signature_requests", "dotted_line_templates", column: "template_id"
  add_foreign_key "dotted_line_signers", "dotted_line_signature_requests", column: "signature_request_id"
  add_foreign_key "dotted_line_signing_keys", "dotted_line_signing_keys", column: "replaced_by_key_id"
end
