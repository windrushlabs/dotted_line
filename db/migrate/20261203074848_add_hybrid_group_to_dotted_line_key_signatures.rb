class AddHybridGroupToDottedLineKeySignatures < ActiveRecord::Migration[8.1]
  def change
    add_column :dotted_line_key_signatures, :hybrid_group, :string
    add_index :dotted_line_key_signatures, :hybrid_group
  end
end
