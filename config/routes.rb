DottedLine::Engine.routes.draw do
  root to: "signature_requests#index"

  resources :templates do
    member do
      get :pdf
      post :create_signature_request
    end
    resources :fields, controller: "template_fields", only: %i[create update destroy]
  end

  resources :signature_requests, path: "requests" do
    member do
      get :pdf
      get :signed_pdf
      get :tsa_token
      get :manifest
      get :checksums
      get :verification_bundle
      post :send_out
      post :void
      post :seal
      post :seal_with_collector_key
      post :reseal_archive
    end
    resources :evidence_artifacts, only: %i[create destroy] do
      get :download, on: :member
    end
    resources :signers, only: %i[create update destroy] do
      member do
        post :resend_invitation
        get :in_person, to: "in_person_signings#show"
        post :in_person, to: "in_person_signings#create"
      end
    end
    resources :fields, controller: "signature_request_fields", only: %i[create update destroy]
  end

  resources :signing_keys, path: "keys", only: %i[index show new create] do
    member do
      post :rotate
      post :revoke
    end
  end

  resources :user_signing_keys, path: "my_keys", only: %i[index show new create] do
    member do
      post :rotate
      post :revoke
    end
  end

  resources :user_saved_signatures, path: "my_signatures", only: %i[index create destroy]

  get "s/:token", to: "signings#show", as: :signing
  get "s/:token/pdf", to: "signings#pdf", as: :signing_pdf
  get "s/:token/signed_pdf", to: "signings#signed_pdf", as: :signing_signed_pdf
  get "s/:token/tsa_token", to: "signings#tsa_token", as: :signing_tsa_token
  get "s/:token/manifest", to: "signings#manifest", as: :signing_manifest
  get "s/:token/checksums", to: "signings#checksums", as: :signing_checksums
  get "s/:token/verification_bundle", to: "signings#verification_bundle", as: :signing_verification_bundle
  post "s/:token/otp", to: "signings#request_otp", as: :signing_otp
  post "s/:token/verify_otp", to: "signings#verify_otp", as: :signing_verify_otp
  post "s/:token/key_challenge", to: "signings#request_key_challenge", as: :signing_key_challenge
  post "s/:token/verify_key", to: "signings#verify_key_auth", as: :signing_verify_key_auth
  post "s/:token/sign", to: "signings#sign", as: :signing_complete
  post "s/:token/decline", to: "signings#decline", as: :signing_decline
end
