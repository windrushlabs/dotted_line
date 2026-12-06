require "test_helper"

module DottedLine
  class PdfGeometryTest < ActiveSupport::TestCase
    test "converts normalized top-left coordinates across 0, 90, 180, and 270 degree rotations and cropbox offsets" do
      field = Field.new(x: 0.1, y: 0.2, width: 0.3, height: 0.1)
      media_box = [ 10.0, 20.0, 610.0, 820.0 ]

      rect0 = PdfGeometry.field_rect(field:, media_box:, rotation: 0)
      assert_in_delta 70.0, rect0.origin_x, 0.01
      assert_in_delta 580.0, rect0.origin_y, 0.01
      assert_in_delta 180.0, rect0.width, 0.01
      assert_in_delta 80.0, rect0.height, 0.01
      assert_equal 0, rect0.rotation

      rect90 = PdfGeometry.field_rect(field:, media_box:, rotation: 90)
      assert_in_delta 190.0, rect90.origin_x, 0.01
      assert_in_delta 100.0, rect90.origin_y, 0.01
      assert_in_delta 240.0, rect90.width, 0.01
      assert_in_delta 60.0, rect90.height, 0.01
      assert_equal 90, rect90.rotation

      rect180 = PdfGeometry.field_rect(field:, media_box:, rotation: 180)
      assert_in_delta 550.0, rect180.origin_x, 0.01
      assert_in_delta 260.0, rect180.origin_y, 0.01
      assert_in_delta 180.0, rect180.width, 0.01
      assert_in_delta 80.0, rect180.height, 0.01
      assert_equal 180, rect180.rotation

      rect270 = PdfGeometry.field_rect(field:, media_box:, rotation: 270)
      assert_in_delta 430.0, rect270.origin_x, 0.01
      assert_in_delta 740.0, rect270.origin_y, 0.01
      assert_in_delta 240.0, rect270.width, 0.01
      assert_in_delta 60.0, rect270.height, 0.01
      assert_equal 270, rect270.rotation
    end
  end
end
