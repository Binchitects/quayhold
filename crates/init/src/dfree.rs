//! Samba's `dfree command`: the size and free space a client sees. It is the tightest storage limit
//! above the folder being asked about, or the disk itself when there is none.

pub fn run() -> anyhow::Result<()> {
    // smbd runs this in the share's folder and names the directory asked about.
    let here = std::env::current_dir()?.join(std::env::args().nth(2).unwrap_or_default());
    let here: std::path::PathBuf = here.components().collect();
    let usage: serde_json::Value = std::fs::read("/state/usage.json").ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let tightest = usage["folders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let limit = f["limit"].as_u64().filter(|l| *l > 0 && f["enforce"].as_bool() == Some(true))?;
            let dir = std::path::Path::new("/data").join(f["path"].as_str()?);
            here.starts_with(dir).then(|| (limit, limit.saturating_sub(f["used"].as_u64().unwrap_or(0))))
        })
        .min_by_key(|(_, free)| *free);
    let mut disk: libc::statvfs = unsafe { std::mem::zeroed() };
    anyhow::ensure!(unsafe { libc::statvfs(c".".as_ptr(), &mut disk) } == 0, "statvfs failed");
    let (total, free) = (disk.f_blocks * disk.f_frsize, disk.f_bavail * disk.f_frsize);
    let (total, free) = tightest.map_or((total, free), |(limit, left)| (limit, left.min(free)));
    println!("{} {} 1024", total / 1024, free / 1024);
    Ok(())
}
