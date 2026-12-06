class CreateDottedLineEvidenceArtifacts < ActiveRecord::Migration[8.1]
  def change
    create_table :dotted_line_evidence_artifacts do |t|
      t.references :signature_request, null: false, foreign_key: { to_table: :dotted_line_signature_requests }
      t.string :label, null: false
      t.string :kind, null: false, default: "other"
      t.string :filename, null: false
      t.string :content_type, null: false
      t.bigint :byte_size, null: false
      t.string :sha256, null: false
      t.string :uploaded_by_email
      t.text :notes

      t.timestamps
    end

    add_column :dotted_line_signature_requests, :package_manifest_json, :text
    add_column :dotted_line_signature_requests, :package_manifest_sha256, :string
    add_column :dotted_line_signature_requests, :package_merkle_root, :string
  end
end
