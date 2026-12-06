class CreateDottedLineTables < ActiveRecord::Migration[8.1]
  def change
    create_table :dotted_line_templates do |t|
      t.string :title, null: false
      t.text :description

      t.timestamps
    end

    create_table :dotted_line_signature_requests do |t|
      t.string :title, null: false
      t.text :message
      t.references :template, foreign_key: { to_table: :dotted_line_templates }
      t.references :signable, polymorphic: true
      t.string :status, null: false, default: "draft"
      t.string :original_sha256
      t.string :signed_sha256
      t.string :audit_chain_head_sha256
      t.binary :tsa_token
      t.datetime :sent_at
      t.datetime :completed_at
      t.datetime :declined_at

      t.timestamps
    end
    add_index :dotted_line_signature_requests, :status

    create_table :dotted_line_signers do |t|
      t.references :signature_request, null: false, foreign_key: { to_table: :dotted_line_signature_requests }
      t.string :name, null: false
      t.string :email, null: false
      t.string :role, null: false, default: "Signer"
      t.integer :signing_order, null: false, default: 1
      t.string :status, null: false, default: "pending"
      t.string :auth_mode, null: false, default: "email_link"
      t.string :token_digest
      t.string :otp_code_digest
      t.datetime :otp_sent_at
      t.datetime :otp_verified_at
      t.integer :otp_attempts, null: false, default: 0
      t.datetime :notified_at
      t.datetime :consented_at
      t.datetime :signed_at
      t.datetime :declined_at
      t.text :decline_reason

      t.timestamps
    end
    add_index :dotted_line_signers, :token_digest, unique: true, where: "token_digest IS NOT NULL"
    add_index :dotted_line_signers, %i[signature_request_id email], unique: true
    add_index :dotted_line_signers, %i[signature_request_id signing_order], name: "idx_dotted_line_signers_request_order"

    create_table :dotted_line_fields do |t|
      t.references :signature_request, foreign_key: { to_table: :dotted_line_signature_requests }
      t.references :template, foreign_key: { to_table: :dotted_line_templates }
      t.references :signer, foreign_key: { to_table: :dotted_line_signers }
      t.string :role
      t.string :field_type, null: false
      t.string :label
      t.boolean :required, null: false, default: true
      t.integer :page, null: false, default: 1
      t.float :x, null: false
      t.float :y, null: false
      t.float :width, null: false
      t.float :height, null: false
      t.text :value
      t.text :signature_data
      t.datetime :filled_at

      t.timestamps
    end
    add_index :dotted_line_fields, %i[signature_request_id page]
    add_index :dotted_line_fields, %i[template_id page]

    create_table :dotted_line_audit_events do |t|
      t.references :signature_request, null: false, foreign_key: { to_table: :dotted_line_signature_requests }
      t.references :signer, foreign_key: { to_table: :dotted_line_signers }
      t.integer :sequence_number, null: false
      t.string :event_type, null: false
      t.datetime :occurred_at, precision: 6, null: false
      t.string :actor_email
      t.string :ip_address
      t.string :user_agent
      t.string :original_sha256
      t.json :payload, null: false, default: {}
      t.string :previous_event_hash, null: false
      t.string :event_hash, null: false
      t.datetime :created_at, precision: 6, null: false
    end
    add_index :dotted_line_audit_events, %i[signature_request_id sequence_number], unique: true, name: "idx_dotted_line_audit_events_request_seq"
    add_index :dotted_line_audit_events, :event_hash, unique: true
  end
end
