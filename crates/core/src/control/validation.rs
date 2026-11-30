use std::collections::HashSet;
use std::io;

use super::store::{absolute_path, lock_path};
use crate::config::{BindLocation, ResolvedConfig, ValidatedConfigs};

pub fn validate_resources(validated: &ValidatedConfigs) -> io::Result<()> {
    let mut paths = HashSet::new();
    for group in &validated.dns_groups {
        if let Some(path) = group
            .fake_ip
            .as_ref()
            .and_then(|options| options.state_file.as_ref())
        {
            let path = absolute_path(path)?;
            paths.insert(lock_path(&path));
            paths.insert(path);
        }
    }
    for config in &validated.configs {
        let ResolvedConfig::Server(server) = config;
        if let BindLocation::Path(path) = &server.bind_location
            && !paths.is_empty()
        {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            let parent = match parent.canonicalize() {
                Ok(parent) => parent,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if path
                .file_name()
                .is_some_and(|name| paths.contains(&parent.join(name)))
            {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "proxy socket overlaps controller or state path",
                ));
            }
        }
    }
    Ok(())
}
