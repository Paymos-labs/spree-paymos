# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
$LOAD_PATH.unshift(__dir__)

Dir.glob(File.expand_path("test_*.rb", __dir__)).sort.each do |test_file|
  require test_file
end
