class Net4nalyzer < Formula
  desc "Bandwidth, latency, Wi-Fi, LAN device and security analyzer for macOS"
  homepage "https://github.com/KustomApe/net4nalyzer"
  url "https://github.com/KustomApe/net4nalyzer.git",
      tag:      "@tag@",
      revision: "@revision@"
  head "https://github.com/KustomApe/net4nalyzer.git", branch: "master"

  depends_on "rust" => :build
  depends_on arch: :arm64
  depends_on :macos

  def install
    ENV["VERSION"] = version.to_s
    ENV["BUILD"] = "1"
    system "scripts/bundle.sh", "--out", prefix
    bin.install_symlink prefix/"Net4nalyzer.app/Contents/MacOS/net4nalyzer"
  end

  def caveats
    <<~EOS
      The app was built into:
        #{opt_prefix}/Net4nalyzer.app
      Open it with:
        open #{opt_prefix}/Net4nalyzer.app
      or copy it to /Applications. The `net4nalyzer` command runs the CLI (`net4nalyzer help`).
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/net4nalyzer --version")
  end
end
