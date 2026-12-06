class CreateDottedLineSigningKeys < ActiveRecord::Migration[8.1]
  def change
    create_table :dotted_line_signing_keys do |t|
      t.string :owner_email, null: false
      t.string :owner_name, null: false
      t.references :owner, polymorphic: true
      t.string :label, null: false
      t.string :key_type, null: false
      t.text :public_key_pem, null: false
      t.text :certificate_pem
      t.string :credential_id
      t.string :fingerprint_sha256, null: false
      t.string :status, null: false, default: "active"
      t.references :replaced_by_key, foreign_key: { to_table: :dotted_line_signing_keys }
      t.datetime :revoked_at, precision: 6
      t.datetime :revocation_recorded_at, precision: 6
      t.string :revocation_reason
      t.text :revocation_notes
      t.string :revoked_by_email
      t.string :audit_chain_head_sha256

      t.timestamps
    end
    add_index :dotted_line_signing_keys, :fingerprint_sha256, unique: true
    add_index :dotted_line_signing_keys, :owner_email
    add_index :dotted_line_signing_keys, :status
    add_index :dotted_line_signing_keys, :credential_id, unique: true, where: "credential_id IS NOT NULL"

    create_table :dotted_line_key_audit_events do |t|
      t.references :signing_key, null: false, foreign_key: { to_table: :dotted_line_signing_keys }
      t.integer :sequence_number, null: false
      t.string :event_type, null: false
      t.datetime :occurred_at, precision: 6, null: false
      t.string :actor_email
      t.string :ip_address
      t.string :user_agent
      t.string :key_fingerprint_sha256, null: false
      t.json :payload, null: false, default: {}
      t.string :previous_event_hash, null: false
      t.string :event_hash, null: false
      t.datetime :created_at, precision: 6, null: false
    end
    add_index :dotted_line_key_audit_events, %i[signing_key_id sequence_number], unique: true, name: "idx_dotted_line_key_audit_events_key_seq"
    add_index :dotted_line_key_audit_events, :event_hash, unique: true

    create_table :dotted_line_key_signatures do |t|
      t.references :signature_request, null: false, foreign_key: { to_table: :dotted_line_signature_requests }
      t.references :signer, foreign_key: { to_table: :dotted_line_signers }
      t.references :signing_key, null: false, foreign_key: { to_table: :dotted_line_signing_keys }
      t.string :algorithm, null: false
      t.text :payload_json, null: false
      t.string :payload_sha256, null: false
      t.text :signature_base64, null: false
      t.string :signature_sha256, null: false
      t.text :authenticator_data_base64
      t.text :client_data_json
      t.datetime :signed_at, precision: 6, null: false
      t.binary :tsa_token

      t.timestamps
    end
  end
end
