// SPDX-License-Identifier: GPL-3.0-or-later
//! Docker ARMv7-A cross-build, ABI gate, and optional 2-pass reproducibility check.

use crate::{abi, layer, run_cmd, sha256_file};
use anyhow::{Context, Result, bail};
use clap::Args;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const TARGET: &str = "armv7-unknown-linux-gnueabihf";
const FEATURES: &str = "bluez-dbus,arm-neon";

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct BuildArmhfArgs {
    /// Output directory for cprxd-armhf, SHA256SUMS.armhf, and optional layer archive.
    #[arg(long, default_value = "dist")]
    pub out_dir: PathBuf,
    /// Also pack deterministic cprxd-layer-<version>.tar.zst.
    #[arg(long)]
    pub layer: bool,
    /// Layer version string (defaults to workspace package version).
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    pub version: String,
    /// Run two independent clean builds from distinct paths and assert bit-exact equality.
    #[arg(long)]
    pub repro: bool,
    /// Also run strict ARMv7 clippy (default + --no-default-features, -D warnings).
    #[arg(long)]
    pub clippy: bool,
    /// Pass --offline to Cargo inside the build container.
    #[arg(long)]
    pub offline: bool,
    /// Optional host directory holding registry/, git/, and target/ caches.
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,
}

struct ContainerGuard(String);
impl Drop for ContainerGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

struct Ctx {
    root: PathBuf,
    image: String,
    reg: String,
    git: String,
    tgt: Option<String>,
    offline: bool,
}

impl Ctx {
    fn docker(&self, verb: &str, src_dir: &str, tgt_dir: Option<&str>) -> Command {
        let mut cmd = Command::new("docker");
        cmd.arg(verb).args((verb == "run").then_some("--rm"));
        for mount in [
            format!("{}:{src_dir}:ro", self.root.display()),
            format!("{}:/usr/local/cargo/registry", self.reg),
            format!("{}:/usr/local/cargo/git", self.git),
        ] {
            cmd.args(["-v", &mount]);
        }
        cmd.args(["-w", src_dir, "-e", "CARGO_INCREMENTAL=0"]);
        if let Some(dir) = tgt_dir {
            if dir == "/cache/target"
                && let Some(host_tgt) = &self.tgt
            {
                cmd.args(["-v", &format!("{host_tgt}:/cache/target")]);
            }
            cmd.args(["-e", &format!("CARGO_TARGET_DIR={dir}")]);
        }
        cmd
    }
}

pub fn run(root: &Path, args: &BuildArmhfArgs) -> Result<()> {
    if args.version.is_empty() || args.version.contains(['/', '\\']) || args.version.contains("..")
    {
        bail!("invalid --version '{}'", args.version);
    }
    let root = fs::canonicalize(root)?;
    let (reg, git, tgt) = resolve_caches(args.cache_dir.as_deref(), args.repro)?;
    let ctx = Ctx {
        image: ensure_image(&root)?,
        reg,
        git,
        tgt,
        offline: args.offline,
        root,
    };
    let out_dir = if args.out_dir.is_absolute() {
        args.out_dir.clone()
    } else {
        ctx.root.join(&args.out_dir)
    };
    fs::create_dir_all(&out_dir)?;

    if args.clippy {
        for flag in [None, Some("--no-default-features")] {
            let tgt_dir = ctx
                .tgt
                .as_deref()
                .map_or("/tmp/clippy", |_| "/cache/target");
            let mut cmd = ctx.docker("run", "/src", Some(tgt_dir));
            cmd.arg(&ctx.image)
                .args(["cargo", "clippy", "--locked"])
                .args(ctx.offline.then_some("--offline"))
                .args(["--target", TARGET, "-p", "cprxd"])
                .args(flag)
                .args(["--all-targets", "--features", FEATURES])
                .args(["--", "-D", "warnings"]);
            run_cmd(&mut cmd, "docker armhf clippy")?;
        }
    }

    let layer_name = format!("cprxd-layer-{}.tar.zst", args.version);
    let out_bin = out_dir.join("cprxd-armhf");
    let out_layer = args.layer.then(|| out_dir.join(&layer_name));

    let passes: Vec<(&str, &str, bool, bool)> = if args.repro {
        if !ctx.offline {
            let mut fetch = ctx.docker("run", "/src", None);
            fetch.arg(&ctx.image).args(["cargo", "fetch", "--locked"]);
            run_cmd(&mut fetch, "docker cargo fetch")?;
        }
        vec![
            ("/work/repro-alpha", "/tmp/tgt-a", true, true),
            ("/work/repro-beta", "/tmp/tgt-b", true, true),
        ]
    } else {
        let tgt_dir = ctx.tgt.as_deref().map_or("/tmp/clean", |_| "/cache/target");
        vec![("/src", tgt_dir, ctx.offline, false)]
    };

    let tmp = out_dir.join(format!(".armhf-work-{}", std::process::id()));
    fs::create_dir_all(&tmp)?;
    let work_res = (|| -> Result<()> {
        let (mut bin_sha, mut layer_sha) = (None, None);
        for (idx, &(src, tgt, off, net_none)) in passes.iter().enumerate() {
            let bin = tmp.join(format!("bin-{idx}"));
            build_pass(&ctx, src, tgt, off, net_none, &bin)?;
            let sha = sha256_file(&bin)?;
            if bin_sha.as_deref().is_some_and(|prev| prev != sha) {
                bail!("reproducibility failure: ARMv7 binaries differ across passes");
            }
            bin_sha = Some(sha);

            if out_layer.is_some() {
                let lpath = tmp.join(format!("layer-{idx}.tar.zst"));
                let lsha = layer::package(&bin, &lpath)?;
                if layer_sha.as_deref().is_some_and(|prev| prev != lsha) {
                    bail!("reproducibility failure: layer archives differ across passes");
                }
                layer_sha = Some(lsha);
            }
        }
        if args.repro {
            println!("REPRODUCIBILITY GATE: PASS");
        }
        fs::rename(tmp.join("bin-0"), &out_bin)?;
        if let Some(lp) = &out_layer {
            fs::rename(tmp.join("layer-0.tar.zst"), lp)?;
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp);
    work_res?;

    let mut sums = format!("{}  cprxd-armhf\n", sha256_file(&out_bin)?);
    if let Some(lp) = &out_layer {
        sums.push_str(&format!("{}  {layer_name}\n", sha256_file(lp)?));
    }
    fs::write(out_dir.join("SHA256SUMS.armhf"), &sums)?;
    print!("{sums}");
    Ok(())
}

fn ensure_image(root: &Path) -> Result<String> {
    if let Ok(img) = std::env::var("CPRXD_DOCKER_IMAGE")
        && !img.is_empty()
    {
        return Ok(img);
    }
    let df = root.join("scripts/Dockerfile.armhf");
    let image = format!("cprxd-armhf:{}", &sha256_file(&df)?[..12]);
    let exists = Command::new("docker")
        .args(["image", "inspect", &image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("run docker image inspect")?
        .success();
    if !exists {
        run_cmd(
            Command::new("docker")
                .args(["build", "-f"])
                .arg(&df)
                .args(["-t", &image])
                .arg(root.join("scripts")),
            "docker build scripts/Dockerfile.armhf",
        )?;
    }
    Ok(image)
}

fn resolve_caches(
    cache_dir: Option<&Path>,
    repro: bool,
) -> Result<(String, String, Option<String>)> {
    let Some(dir) = cache_dir else {
        return Ok((
            "cprxd-cargo-registry".into(),
            "cprxd-cargo-git".into(),
            (!repro).then(|| "cprxd-cargo-target-armhf".into()),
        ));
    };
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    for sub in ["registry", "git", "target"] {
        fs::create_dir_all(abs.join(sub))?;
    }
    Ok((
        abs.join("registry").to_string_lossy().into_owned(),
        abs.join("git").to_string_lossy().into_owned(),
        (!repro).then(|| abs.join("target").to_string_lossy().into_owned()),
    ))
}

fn build_pass(
    ctx: &Ctx,
    src_dir: &str,
    tgt_dir: &str,
    offline: bool,
    net_none: bool,
    out_bin: &Path,
) -> Result<()> {
    let epoch = std::env::var("SOURCE_DATE_EPOCH").unwrap_or_else(|_| "0".into());
    let flags = format!(
        "-C target-cpu=cortex-a9 -C force-unwind-tables=no \
         --remap-path-prefix={src_dir}=/cprxd \
         --remap-path-prefix={tgt_dir}=/target \
         --remap-path-prefix=/usr/local/cargo=/cargo \
         --remap-path-prefix=/usr/local/rustup=/rustup"
    );
    let mut cmd = ctx.docker("create", src_dir, Some(tgt_dir));
    for kv in [
        "TZ=UTC".into(),
        "LC_ALL=C".into(),
        format!("SOURCE_DATE_EPOCH={epoch}"),
        format!("RUSTFLAGS={flags}"),
    ] {
        cmd.args(["-e", &kv]);
    }
    cmd.args(net_none.then_some("--network"))
        .args(net_none.then_some("none"))
        .arg(&ctx.image)
        .args(["cargo", "build", "--locked", "--release"])
        .args(["--no-default-features", "--target", TARGET])
        .args(["-p", "cprxd", "--features", FEATURES])
        .args(offline.then_some("--offline"));

    let out = cmd.output().context("docker create")?;
    if !out.status.success() {
        bail!(
            "docker create failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let cid = String::from_utf8(out.stdout)?.trim().to_string();
    let _guard = ContainerGuard(cid.clone());

    run_cmd(
        Command::new("docker").args(["start", "-a", &cid]),
        "docker armhf build",
    )?;
    run_cmd(
        Command::new("docker")
            .args(["cp", &format!("{cid}:{tgt_dir}/{TARGET}/release/cprxd")])
            .arg(out_bin),
        "docker cp cprxd-armhf",
    )?;
    #[cfg(unix)]
    fs::set_permissions(out_bin, fs::Permissions::from_mode(0o755))?;
    abi::verify_armhf_abi(out_bin)
}
