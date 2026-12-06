source "https://rubygems.org"

ruby file: ".ruby-version"

gemspec

gem "propshaft"
gem "puma"
gem "sqlite3"

group :development, :test do
  gem "brakeman", require: false
  gem "debug", platforms: %i[mri mingw x64_mingw]
  gem "mocha"
  gem "rubocop-rails-omakase", require: false
  gem "webmock"
end
