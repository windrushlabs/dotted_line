require "test_helper"

module DottedLine
  class SignatureRequestTest < ActiveSupport::TestCase
    test "defaults blank title from attached original pdf filename" do
      signature_request = SignatureRequest.new
      attach_sample_pdf(signature_request, :original_pdf, filename: "Master Services Agreement.pdf")
      signature_request.save!

      assert_equal "Master Services Agreement", signature_request.title
    end

    test "records original_sha256 of the attached pdf at send time" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      bytes = build_sample_pdf(text: "Deterministic Hash Content")
      blob = ActiveStorage::Blob.create_and_upload!(io: StringIO.new(bytes), filename: "hash.pdf", content_type: "application/pdf")
      signature_request.update!(original_pdf: blob.signed_id)

      assert_nil signature_request.original_sha256

      signature_request.send_out!

      assert_equal Digest::SHA256.hexdigest(bytes), signature_request.reload.original_sha256
    end

    test "send_out! refuses a field with no signer" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.fields.create!(field_type: "text", page: 1, x: 0.1, y: 0.5, width: 0.3, height: 0.04)

      assert_raises(DottedLine::SigningError) { signature_request.send_out! }
      assert signature_request.reload.draft?
    end

    test "send_out! refuses a restricted pdf" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      restricted = Prawn::Document.new { |pdf| pdf.text "Restricted Contract" }.tap { |pdf| pdf.encrypt_document(permissions: { modify_contents: false }) }.render
      signature_request.original_pdf.attach(io: StringIO.new(restricted), filename: "restricted.pdf", content_type: "application/pdf")
      signature_request.save!

      error = assert_raises(DottedLine::SigningError) { signature_request.send_out! }
      assert_match(/restricted/, error.message)
      assert signature_request.reload.draft?
    end

    test "send_out! refuses a field placed past the last page of the pdf" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signature_request.fields.create!(signer: dotted_line_signers(:alex), field_type: "text", page: 2, x: 0.1, y: 0.5, width: 0.3, height: 0.04)

      assert_raises(DottedLine::SigningError) { signature_request.send_out! }
      assert signature_request.reload.draft?
    end

    test "creates signature request from template with cloned pdf, fields, and role-matched signers" do
      template = dotted_line_templates(:msa)
      attach_sample_pdf(template, :pdf, filename: "msa.pdf")
      template.fields.create!(role: "Client", field_type: "signature", page: 1, x: 0.1, y: 0.7, width: 0.25, height: 0.06)
      template.fields.create!(role: "Vendor", field_type: "date", page: 1, x: 0.5, y: 0.7, width: 0.18, height: 0.04)

      signature_request = SignatureRequest.create_from_template!(
        template,
        title: "MSA for Acme",
        signers_attributes: [
          { name: "Alexandria Montgomerie-Vance", email: "alex@acme.example.com", role: "Client", signing_order: 1 },
          { name: "Bo Li", email: "bo@vendor.example.com", role: "Vendor", signing_order: 2 }
        ]
      )

      assert signature_request.original_pdf.attached?
      assert_equal 2, signature_request.fields.count
      assert_equal "alex@acme.example.com", signature_request.fields.find_by!(field_type: "signature").signer.email
      assert_equal "bo@vendor.example.com", signature_request.fields.find_by!(field_type: "date").signer.email
      assert signature_request.verify_audit_chain
    end

    test "sequential signing notifies in order, seals on completion, emits notifications, and emails all parties" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!

      alex = dotted_line_signers(:alex)
      bo = dotted_line_signers(:bo)
      alex_sig = signature_request.fields.create!(signer: alex, field_type: "signature", page: 1, x: 0.1, y: 0.6, width: 0.25, height: 0.06)
      bo_sig = signature_request.fields.create!(signer: bo, field_type: "signature", page: 1, x: 0.1, y: 0.75, width: 0.25, height: 0.06)

      events = []
      subscriber = ActiveSupport::Notifications.subscribe(/\Adotted_line\./) do |name, _start, _finish, _id, payload|
        events << [ name, payload ]
      end

      signature_request.send_out!(actor_email: "admin@example.com", ip_address: "192.0.2.1")

      assert signature_request.reload.sent?
      assert alex.reload.notified?
      assert bo.reload.pending?
      assert_nil bo.token_digest
      assert_equal 1, ActionMailer::Base.deliveries.size
      assert_equal [ alex.email ], ActionMailer::Base.deliveries.last.to

      alex.complete_signing!(
        field_values: { alex_sig.id => { value: alex.name, signature_data: SAMPLE_PNG_DATA_URL } },
        consented: true,
        ip_address: "192.0.2.10"
      )

      assert alex.reload.signed?
      assert bo.reload.notified?
      assert bo.token_digest.present?
      assert signature_request.reload.sent?
      bo_notified = signature_request.audit_events.find_by!(event_type: "signer_notified", signer: bo)
      assert_nil bo_notified.ip_address
      assert_nil bo_notified.actor_email
      assert_equal 2, ActionMailer::Base.deliveries.size
      assert_equal [ bo.email ], ActionMailer::Base.deliveries.last.to

      ActionMailer::Base.deliveries.clear
      bo.complete_signing!(
        field_values: { bo_sig.id => { value: bo.name, signature_data: SAMPLE_PNG_DATA_URL } },
        consented: true,
        ip_address: "192.0.2.11"
      )
      assert_empty ActionMailer::Base.deliveries
      perform_enqueued_jobs(only: ActionMailer::MailDeliveryJob)

      assert signature_request.reload.completed?
      assert signature_request.signed_pdf.attached?
      assert_equal Digest::SHA256.hexdigest(signature_request.signed_pdf.download), signature_request.signed_sha256
      assert signature_request.verify_audit_chain

      recipients = ActionMailer::Base.deliveries.flat_map(&:to).sort
      assert_equal [ "admin@example.com", alex.email, bo.email ].sort, recipients
      assert ActionMailer::Base.deliveries.all? { |mail| mail.attachments.any? { |a| a.filename.end_with?("-signed.pdf") } }

      event_names = events.map(&:first)
      assert_includes event_names, "dotted_line.signature_request.sent"
      assert_includes event_names, "dotted_line.signer.signed"
      assert_includes event_names, "dotted_line.signature_request.completed"
    ensure
      ActiveSupport::Notifications.unsubscribe(subscriber) if subscriber
    end

    test "parallel signers with same signing_order are notified together and complete after all sign" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!

      alex = dotted_line_signers(:alex)
      bo = dotted_line_signers(:bo)
      bo.update!(signing_order: 1)

      signature_request.send_out!(actor_email: "admin@example.com")

      assert alex.reload.notified?
      assert bo.reload.notified?
      assert_equal 2, ActionMailer::Base.deliveries.size

      alex.complete_signing!(field_values: {}, consented: true)
      assert signature_request.reload.sent?

      bo.complete_signing!(field_values: {}, consented: true)
      assert signature_request.reload.completed?
    end

    test "send_out! refuses a layered PDF that the default stamper cannot rebuild but the qpdf stamper can" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      layered_pdf = Prawn::Document.new { |doc| doc.renderer.state.store.root.data[:OCProperties] = { OCGs: [], D: {} } }.render
      signature_request.original_pdf.attach(io: StringIO.new(layered_pdf), filename: "layered.pdf", content_type: "application/pdf")
      signature_request.save!

      assert_raises(SigningError) { signature_request.send_out! }
      assert signature_request.reload.draft?
      assert_empty ActionMailer::Base.deliveries

      DottedLine.configure { |config| config.pdf_stamper = PdfStampers::Qpdf.new }
      signature_request.send_out!
      assert signature_request.reload.sent?
    end

    test "decline transitions signature request to declined, emits notification, and blocks further signing" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      alex = dotted_line_signers(:alex)
      signature_request.send_out!

      declined_events = []
      subscriber = ActiveSupport::Notifications.subscribe("dotted_line.signature_request.declined") do |*args|
        declined_events << args.last
      end

      alex.decline!(reason: "Terms need revision", ip_address: "192.0.2.99")

      assert signature_request.reload.declined?
      assert alex.reload.declined?
      assert_equal "Terms need revision", alex.decline_reason
      assert_equal 1, declined_events.size
      assert_equal "Terms need revision", declined_events.first[:reason]
      assert signature_request.verify_audit_chain

      assert_raises(DottedLine::SigningError) do
        alex.complete_signing!(field_values: {}, consented: true)
      end
    ensure
      ActiveSupport::Notifications.unsubscribe(subscriber) if subscriber
    end

    test "void! closes a sent request to its signers and records who voided it" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      alex = dotted_line_signers(:alex)
      bo = dotted_line_signers(:bo)
      signature_request.send_out!
      alex.complete_signing!(field_values: {}, consented: true)

      voided_events = []
      subscriber = ActiveSupport::Notifications.subscribe("dotted_line.signature_request.voided") { |*args| voided_events << args.last }

      signature_request.void!(actor_email: "admin@example.com", ip_address: "192.0.2.1")

      assert signature_request.reload.voided?
      assert_nil Signer.find_by_raw_token(alex.issue_token!)
      assert_equal "admin@example.com", signature_request.audit_events.last.actor_email
      assert signature_request.audit_events.last.signature_request_voided?
      assert signature_request.verify_audit_chain
      assert_equal [ signature_request.id ], voided_events.pluck(:signature_request_id)

      assert_no_difference -> { ActionMailer::Base.deliveries.size } do
        assert_raises(SigningError) { bo.complete_signing!(field_values: {}, consented: true) }
        assert_raises(SigningError) { bo.resend_invitation! }
      end
    ensure
      ActiveSupport::Notifications.unsubscribe(subscriber) if subscriber
    end

    test "void! refuses a request that is not out for signing or that everyone has signed" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      assert_raises(SigningError) { signature_request.void! }

      signature_request.update!(status: "sent")
      signature_request.signers.each { |signer| signer.update!(status: "signed", signed_at: Time.current) }

      assert_raises(SigningError) { signature_request.void! }
      assert signature_request.reload.sent?
    end

    test "audit events are append-only and chain detects tampering" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!

      event1 = signature_request.record_audit_event!(event_type: "signature_request_created", actor_email: "admin@example.com", user_agent: "Mozilla/5.0", payload: { b: 2, a: 1 })
      event2 = signature_request.record_audit_event!(event_type: "signature_request_sent", actor_email: "admin@example.com", payload: { signer_count: 2 })

      assert_equal AuditEvent::GENESIS_HASH, event1.previous_event_hash
      assert_equal event1.event_hash, event2.previous_event_hash
      assert_equal '{"a":1,"b":2}', event1.canonical_payload_json
      assert signature_request.verify_audit_chain

      assert_raises(ActiveRecord::ReadOnlyRecord) { event1.update!(actor_email: "tampered@example.com") }
      assert_raises(ActiveRecord::ReadOnlyRecord) { event1.destroy! }

      event1.reload
      { actor_email: "tampered@example.com", user_agent: "Tampered/1.0" }.each do |column, value|
        AuditEvent.where(id: event1.id).update_all(column => value)
        refute signature_request.reload.verify_audit_chain, "#{column} tampering went undetected"
        AuditEvent.where(id: event1.id).update_all(column => event1.public_send(column))
      end
      assert signature_request.reload.verify_audit_chain
    end

    test "stamps non-Latin-1 names and roles into the completed pdf" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      dotted_line_signers(:bo).destroy!
      alex = dotted_line_signers(:alex)
      alex.update!(name: "Michał Jiří", role: "Président")
      field = signature_request.fields.create!(signer: alex, field_type: "text", page: 1, x: 0.1, y: 0.5, width: 0.3, height: 0.04)

      signature_request.send_out!
      alex.complete_signing!(field_values: { field.id => { value: "Michał Jiří" } }, consented: true)

      assert signature_request.reload.completed?
      reader = PDF::Reader.new(StringIO.new(signature_request.signed_pdf.download))
      assert_includes reader.pages.first.text, "Michał Jiří"
      assert_includes reader.pages.last.text, "Michał Jiří"
      assert_includes reader.pages.last.text, "Président"
    end

    test "a failed seal leaves the signature request sent and a later finalize_completion! completes it" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signer = dotted_line_signers(:otp_signer)
      signer.update!(auth_mode: "email_link")
      signature_request.send_out!

      failing_sealer = mock("pdf_sealer")
      failing_sealer.expects(:seal).raises(StandardError, "TSA unavailable")
      DottedLine.configuration.pdf_sealer = failing_sealer

      assert_raises(StandardError) { signer.complete_signing!(field_values: {}, consented: true) }
      assert signer.reload.signed?
      assert signature_request.reload.sent?

      DottedLine.configuration.pdf_sealer = nil
      signature_request.finalize_completion!

      assert signature_request.reload.completed?
      assert signature_request.signed_pdf.attached?
      assert signature_request.verify_audit_chain
    end

    test "finalize_completion! prints a failed audit chain when the record was changed before sealing" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signer = dotted_line_signers(:otp_signer)
      signer.update!(auth_mode: "email_link")
      signature_request.send_out!
      signer.complete_signing!(field_values: {}, consented: true, finalize: false)
      AuditEvent.where(signature_request:, event_type: "signer_signed").update_all(actor_email: "tampered@example.com")

      signature_request.finalize_completion!

      certificate = PDF::Reader.new(StringIO.new(signature_request.signed_pdf.download)).pages.last.text
      assert_includes certificate, "Audit Chain Integrity: Verification Failed"
    end

    test "resend_invitation! rotates the signing token and only works for a signer waiting to sign" do
      signature_request = dotted_line_signature_requests(:draft_nda)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      alex = dotted_line_signers(:alex)
      signature_request.send_out!
      old_token = signing_token_from(ActionMailer::Base.deliveries.last)

      alex.resend_invitation!(actor_email: "admin@example.com")

      new_mail = ActionMailer::Base.deliveries.last
      assert_equal [ alex.email ], new_mail.to
      assert_nil Signer.find_by_raw_token(old_token)
      assert_equal alex, Signer.find_by_raw_token(signing_token_from(new_mail))

      assert_raises(DottedLine::SigningError) { dotted_line_signers(:bo).resend_invitation! }
    end

    test "signer stores only SHA-256 token digest and enforces email OTP before signing" do
      signature_request = dotted_line_signature_requests(:quick_consent)
      attach_sample_pdf(signature_request, :original_pdf)
      signature_request.save!
      signer = dotted_line_signers(:otp_signer)
      signature_request.send_out!

      raw_token = signer.issue_token!
      assert_not_equal raw_token, signer.token_digest
      assert_equal Digest::SHA256.hexdigest(raw_token), signer.token_digest
      assert_equal signer, Signer.find_by_raw_token(raw_token)
      assert_nil Signer.find_by_raw_token("wrong-token")

      assert signer.otp_required?
      assert_raises(DottedLine::SigningError) do
        signer.complete_signing!(field_values: {}, consented: true)
      end

      code = signer.issue_otp!(ip_address: "192.0.2.50")
      refute signer.verify_otp!("000000")
      assert_equal 1, signer.reload.otp_attempts
      assert signer.verify_otp!(code, ip_address: "192.0.2.50")
      refute signer.reload.otp_required?

      signer.complete_signing!(field_values: {}, consented: true, ip_address: "192.0.2.50")
      assert signature_request.reload.completed?
    end

    private

    def signing_token_from(mail)
      mail.text_part.body.to_s[%r{/s/([A-Za-z0-9_-]+)}, 1]
    end
  end
end
