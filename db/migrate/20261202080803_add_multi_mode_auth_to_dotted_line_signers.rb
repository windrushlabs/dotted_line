class AddMultiModeAuthToDottedLineSigners < ActiveRecord::Migration[8.1]
  def change
    add_column :dotted_line_signers, :phone_number, :string
    add_column :dotted_line_signers, :auth_verified_at, :datetime, precision: 6
    add_column :dotted_line_signers, :auth_metadata, :json, null: false, default: {}
    add_column :dotted_line_signers, :auth_challenge_nonce, :string
    add_column :dotted_line_signers, :auth_challenge_issued_at, :datetime, precision: 6
    add_column :dotted_line_key_signatures, :role, :string, null: false, default: "signer"
  end
end
