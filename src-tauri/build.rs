fn main() {
    println!("cargo:rerun-if-changed=../resources/icon.ico");
    println!("cargo:rerun-if-changed=../resources/icon.png");
    println!("cargo:rerun-if-changed=../resources/emergency-recover.ps1");
    println!("cargo:rerun-if-changed=../resources/emergency-recover.bat");
    println!("cargo:rerun-if-changed=../scripts/ps/common.ps1");
    println!("cargo:rerun-if-changed=../scripts/ps/registry.json");
    println!("cargo:rerun-if-changed=../scripts/ps/audit-offline.ps1");
    println!("cargo:rerun-if-changed=../scripts/ps/snapshot.ps1");
    println!("cargo:rerun-if-changed=../scripts/ps/apply-privacy.ps1");
    println!("cargo:rerun-if-changed=../scripts/ps/firewall-shield.ps1");
    println!("cargo:rerun-if-changed=../scripts/ps/session.ps1");

    let mut windows = tauri_build::WindowsAttributes::new()
        .window_icon_path("../resources/icon.ico");

    // Embed requireAdministrator UAC manifest in release portable builds only,
    // so `tauri dev` and `cargo test` run without UAC prompts.
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        windows = windows.app_manifest(
            r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
</assembly>
"#,
        );
    }

    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("failed to run tauri-build");
}
