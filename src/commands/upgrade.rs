//! `klue upgrade`: update to the latest release with the receipt the KLUE
//! installer leaves behind. Copies built from source or installed with cargo
//! are updated the same way they were installed.

use axoupdater::AxoUpdater;

use crate::{
    api::VERSION,
    error::{Error, Result},
    output,
};

const NOT_INSTALLER: &str = "\
This copy of klue wasn't installed with the KLUE installer, so it can't update itself.
Update it the way you installed it, for example:
  cargo install --git https://github.com/shellvoide/klue-cli --locked
or install the latest release: https://github.com/shellvoide/klue-cli/releases/latest";

pub fn run() -> Result<()> {
    let mut updater = AxoUpdater::new_for("klue-cli");
    if updater.load_receipt().is_err()
        || !updater
            .check_receipt_is_for_this_executable()
            .unwrap_or(false)
    {
        output::note(NOT_INSTALLER);
        return Ok(());
    }
    updater.disable_installer_output();
    match updater.run_sync() {
        Ok(Some(result)) => output::success(format!("Updated klue to {}.", result.new_version_tag)),
        Ok(None) => output::success(format!("klue {VERSION} is the latest version.")),
        Err(err) => return Err(Error::msg(format!("couldn't update klue: {err}"))),
    }
    Ok(())
}
