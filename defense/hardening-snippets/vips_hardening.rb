# config/initializers/vips_hardening.rb
require "vips"

vips_major = Vips.version(0)
vips_minor = Vips.version(1)
vips_micro = Vips.version(2)
if vips_major < 8 || (vips_major == 8 && vips_minor < 13)
  raise "libvips >= 8.13.0 is required; found #{[vips_major, vips_minor, vips_micro].join(".")}"
end

Vips.block_untrusted(true)
