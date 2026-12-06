import "@hotwired/turbo"
import { Application } from "@hotwired/stimulus"
import BuilderController from "dotted_line/controllers/builder_controller"
import SignerController from "dotted_line/controllers/signer_controller"
import SignaturePadController from "dotted_line/controllers/signature_pad_controller"
import DialogController from "dotted_line/controllers/dialog_controller"
import FlashController from "dotted_line/controllers/flash_controller"
import PasskeyController from "dotted_line/controllers/passkey_controller"
import KeyAuthController from "dotted_line/controllers/key_auth_controller"
import InPersonController from "dotted_line/controllers/in_person_controller"
import SavedSignatureController from "dotted_line/controllers/saved_signature_controller"

const application = Application.start()
application.debug = false

application.register("dl-builder", BuilderController)
application.register("dl-signer", SignerController)
application.register("dl-signature-pad", SignaturePadController)
application.register("dl-dialog", DialogController)
application.register("dl-flash", FlashController)
application.register("dl-passkey", PasskeyController)
application.register("dl-key-auth", KeyAuthController)
application.register("dl-in-person", InPersonController)
application.register("dl-saved-signature", SavedSignatureController)
