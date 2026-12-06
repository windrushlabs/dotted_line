class CreateDottedLineSavedSignatures < ActiveRecord::Migration[8.1]
  def change
    create_table :dotted_line_saved_signatures do |t|
      t.string :owner_email, null: false
      t.string :label, null: false
      t.string :kind, null: false, default: "signature"
      t.text :signature_data
      t.string :text_value

      t.timestamps
    end
    add_index :dotted_line_saved_signatures, :owner_email
  end
end
