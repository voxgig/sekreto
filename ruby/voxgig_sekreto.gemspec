# frozen_string_literal: true

# voxgig_plugin is required by the library but not declared here: it has
# no gem, and a dependency nothing can resolve would stop Bundler taking
# this gem from git at all. See README.md, "Installing".
Gem::Specification.new do |spec|
  spec.name        = 'voxgig_sekreto'
  spec.version     = '0.1.0'
  spec.summary     = 'One interface for secrets, wherever they live - Ruby port of @voxgig/sekreto'
  spec.description = 'A chain of secret stores behind one get: env, dotenv, files, a local encrypted vault, and the vault servers and cloud secret managers as plugins.'
  spec.license     = 'MIT'
  spec.authors     = ['Voxgig']
  spec.homepage    = 'https://github.com/voxgig/sekreto'

  spec.files = Dir.chdir(__dir__) { Dir.glob('lib/**/*.rb') + ['README.md'] }.sort
  spec.require_paths = ['lib']

  spec.required_ruby_version = '>= 3.3'

  spec.metadata = {
    'rubygems_mfa_required' => 'true',
    'source_code_uri' => 'https://github.com/voxgig/sekreto/tree/main/ruby',
  }
end
