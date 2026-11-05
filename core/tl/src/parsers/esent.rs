//! A minimal read-only reader for ESE (JET Blue) databases, built on the Windows engine itself (`esent.dll`, which ships
//! with Windows). It exists because the third-party ESE crate could not read a Windows 11 database (see
//! docs/VETTING-parsers.md): Windows' own engine understands every format Windows writes.
//!
//! * No third-party code: functions are looked up in `esent.dll` at run time (nothing to link against).
//! * Read-only: the database is attached read-only, recovery and logging are off, and every file the engine creates
//!   (system, temporary and log files) goes into the scratch folder it is given.
//! * It must only ever be used on a COPY of the evidence, inside a helper process (`srum_reader` does both), so a fault
//!   in the engine on a hostile file cannot take the app down or touch the case.
//!
//! Windows only.

#![cfg(windows)]
#![allow(clippy::missing_safety_doc)]

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
}

// ESE system parameter ids and flags (esent.h)
const PARAM_SYSTEM_PATH: u32 = 0;
const PARAM_TEMP_PATH: u32 = 1;
const PARAM_LOG_FILE_PATH: u32 = 2;
const PARAM_BASE_NAME: u32 = 3;
const PARAM_CIRCULAR_LOG: u32 = 17;
const PARAM_RECOVERY: u32 = 34;
const PARAM_DATABASE_PAGE_SIZE: u32 = 64;
const PARAM_CREATE_PATH_IF_NOT_EXIST: u32 = 100;
const BIT_DB_READ_ONLY: u32 = 0x1;
const BIT_TABLE_READ_ONLY: u32 = 0x4;
const MOVE_FIRST: i32 = i32::MIN;
const COL_INFO: u32 = 0;

const ERR_NO_CURRENT_RECORD: i32 = -1603;
const ERR_OBJECT_NOT_FOUND: i32 = -1305;
const ERR_COLUMN_NOT_FOUND: i32 = -1507;
const WRN_COLUMN_NULL: i32 = 1004;
const WRN_BUFFER_TRUNCATED: i32 = 1006;

/// Rows are capped so a hostile or huge table cannot exhaust memory.
pub const MAX_ROWS: usize = 5_000_000;

#[repr(C)]
struct ColumnDef {
    cb_struct: u32,
    columnid: u32,
    coltyp: u32,
    w_country: u16,
    langid: u16,
    cp: u16,
    w_collate: u16,
    cb_max: u32,
    grbit: u32,
}

type FnCreateInstance = unsafe extern "system" fn(*mut usize, *const u16) -> i32;
type FnSetSystemParameter = unsafe extern "system" fn(*mut usize, usize, u32, usize, *const u16) -> i32;
type FnInit = unsafe extern "system" fn(*mut usize) -> i32;
type FnBeginSession = unsafe extern "system" fn(usize, *mut usize, *const u16, *const u16) -> i32;
type FnAttach = unsafe extern "system" fn(usize, *const u16, u32) -> i32;
type FnOpenDatabase = unsafe extern "system" fn(usize, *const u16, *const u16, *mut u32, u32) -> i32;
type FnOpenTable = unsafe extern "system" fn(usize, u32, *const u16, *const c_void, u32, u32, *mut usize) -> i32;
type FnColumnInfo = unsafe extern "system" fn(usize, usize, *const u16, *mut c_void, u32, u32) -> i32;
type FnMove = unsafe extern "system" fn(usize, usize, i32, u32) -> i32;
type FnRetrieve = unsafe extern "system" fn(usize, usize, u32, *mut c_void, u32, *mut u32, u32, *mut c_void) -> i32;
type FnCloseTable = unsafe extern "system" fn(usize, usize) -> i32;
type FnCloseDatabase = unsafe extern "system" fn(usize, u32, u32) -> i32;
type FnDetach = unsafe extern "system" fn(usize, *const u16) -> i32;
type FnEndSession = unsafe extern "system" fn(usize, u32) -> i32;
type FnTerm = unsafe extern "system" fn(usize) -> i32;

struct Api {
    #[allow(dead_code)]
    lib: *mut c_void,
    create_instance: FnCreateInstance,
    set_param: FnSetSystemParameter,
    init: FnInit,
    begin_session: FnBeginSession,
    attach: FnAttach,
    open_db: FnOpenDatabase,
    open_table: FnOpenTable,
    column_info: FnColumnInfo,
    mv: FnMove,
    retrieve: FnRetrieve,
    close_table: FnCloseTable,
    close_db: FnCloseDatabase,
    detach: FnDetach,
    end_session: FnEndSession,
    term: FnTerm,
}

unsafe fn sym<T: Copy>(lib: *mut c_void, name: &str) -> Result<T, String> {
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    let p = GetProcAddress(lib, n.as_ptr());
    if p.is_null() {
        return Err(format!("esent.dll has no {name}"));
    }
    Ok(std::mem::transmute_copy::<*mut c_void, T>(&p))
}

impl Api {
    fn load() -> Result<Api, String> {
        unsafe {
            let lib = LoadLibraryW(wide("esent.dll").as_ptr());
            if lib.is_null() {
                return Err("esent.dll (the Windows database engine) could not be loaded".into());
            }
            let r = (|| -> Result<Api, String> {
                Ok(Api {
                    lib,
                    create_instance: sym(lib, "JetCreateInstanceW")?,
                    set_param: sym(lib, "JetSetSystemParameterW")?,
                    init: sym(lib, "JetInit")?,
                    begin_session: sym(lib, "JetBeginSessionW")?,
                    attach: sym(lib, "JetAttachDatabaseW")?,
                    open_db: sym(lib, "JetOpenDatabaseW")?,
                    open_table: sym(lib, "JetOpenTableW")?,
                    column_info: sym(lib, "JetGetTableColumnInfoW")?,
                    mv: sym(lib, "JetMove")?,
                    retrieve: sym(lib, "JetRetrieveColumn")?,
                    close_table: sym(lib, "JetCloseTable")?,
                    close_db: sym(lib, "JetCloseDatabase")?,
                    detach: sym(lib, "JetDetachDatabaseW")?,
                    end_session: sym(lib, "JetEndSession")?,
                    term: sym(lib, "JetTerm")?,
                })
            })();
            if r.is_err() {
                FreeLibrary(lib);
            }
            r
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn check(call: &str, code: i32) -> Result<i32, String> {
    if code < 0 { Err(format!("{call} failed (ESE error {code})")) } else { Ok(code) }
}

unsafe fn set_str(api: &Api, instance: &mut usize, id: u32, value: &[u16]) -> Result<(), String> {
    check("set parameter", (api.set_param)(instance as *mut usize, 0, id, 0, value.as_ptr()))?;
    Ok(())
}

/// One cell: the raw bytes, or None for a NULL column.
pub type Cell = Option<Vec<u8>>;

pub struct EseDb {
    api: Api,
    instance: usize,
    session: usize,
    dbid: u32,
    initialised: bool,
    has_session: bool,
    attached: Option<Vec<u16>>,
    db_open: bool,
}

impl EseDb {
    /// Opens `db` (a copy of the evidence) read-only. All engine files go into `scratch`, which must be an empty, private folder.
    pub fn open_read_only(db: &Path, scratch: &Path) -> Result<EseDb, String> {
        std::fs::create_dir_all(scratch).map_err(|e| e.to_string())?;
        let api = Api::load()?;
        let mut me = EseDb { api, instance: 0, session: 0, dbid: 0, initialised: false, has_session: false, attached: None, db_open: false };
        unsafe {
            // 4096 is the page size of Windows 10/11 SRUM databases; it must match the file.
            check("set page size", (me.api.set_param)(std::ptr::null_mut(), 0, PARAM_DATABASE_PAGE_SIZE, 4096, std::ptr::null()))?;
            check("JetCreateInstance", (me.api.create_instance)(&mut me.instance, wide("tracelayer-ese").as_ptr()))?;
            let dir = {
                let mut d = scratch.to_string_lossy().into_owned();
                if !d.ends_with('\\') {
                    d.push('\\');
                }
                wide(&d)
            };
            set_str(&me.api, &mut me.instance, PARAM_SYSTEM_PATH, &dir)?;
            set_str(&me.api, &mut me.instance, PARAM_TEMP_PATH, &dir)?;
            set_str(&me.api, &mut me.instance, PARAM_LOG_FILE_PATH, &dir)?;
            set_str(&me.api, &mut me.instance, PARAM_BASE_NAME, &wide("tlr"))?; // ESE requires exactly three characters
            set_str(&me.api, &mut me.instance, PARAM_RECOVERY, &wide("off"))?;
            check("set circular log", (me.api.set_param)(&mut me.instance, 0, PARAM_CIRCULAR_LOG, 1, std::ptr::null()))?;
            check("set create path", (me.api.set_param)(&mut me.instance, 0, PARAM_CREATE_PATH_IF_NOT_EXIST, 1, std::ptr::null()))?;
            check("JetInit", (me.api.init)(&mut me.instance))?;
            me.initialised = true;
            check("JetBeginSession", (me.api.begin_session)(me.instance, &mut me.session, std::ptr::null(), std::ptr::null()))?;
            me.has_session = true;
            let path = wide_path(db);
            check("JetAttachDatabase", (me.api.attach)(me.session, path.as_ptr(), BIT_DB_READ_ONLY))?;
            me.attached = Some(path.clone());
            check("JetOpenDatabase", (me.api.open_db)(me.session, path.as_ptr(), std::ptr::null(), &mut me.dbid, BIT_DB_READ_ONLY))?;
            me.db_open = true;
        }
        Ok(me)
    }

    /// Reads the named columns of every row of `table`. Ok(None) when the table does not exist. A column that does not
    /// exist yields None cells. Reading stops with an error on the first engine failure, and at `MAX_ROWS` rows.
    pub fn read_table(&self, table: &str, columns: &[&str]) -> Result<Option<Vec<Vec<Cell>>>, String> {
        unsafe {
            let mut tid: usize = 0;
            let code = (self.api.open_table)(self.session, self.dbid, wide(table).as_ptr(), std::ptr::null(), 0, BIT_TABLE_READ_ONLY, &mut tid);
            if code == ERR_OBJECT_NOT_FOUND {
                return Ok(None);
            }
            check("JetOpenTable", code)?;
            let result = self.read_rows(tid, columns);
            (self.api.close_table)(self.session, tid);
            result.map(Some)
        }
    }

    unsafe fn read_rows(&self, tid: usize, columns: &[&str]) -> Result<Vec<Vec<Cell>>, String> {
        let mut ids: Vec<Option<u32>> = Vec::new();
        for name in columns {
            let mut def = ColumnDef { cb_struct: std::mem::size_of::<ColumnDef>() as u32, columnid: 0, coltyp: 0, w_country: 0, langid: 0, cp: 0, w_collate: 0, cb_max: 0, grbit: 0 };
            let code = (self.api.column_info)(self.session, tid, wide(name).as_ptr(), &mut def as *mut ColumnDef as *mut c_void, std::mem::size_of::<ColumnDef>() as u32, COL_INFO);
            if code == ERR_COLUMN_NOT_FOUND {
                ids.push(None);
            } else {
                check("JetGetTableColumnInfo", code)?;
                ids.push(Some(def.columnid));
            }
        }
        let mut rows: Vec<Vec<Cell>> = Vec::new();
        let first = (self.api.mv)(self.session, tid, MOVE_FIRST, 0);
        if first == ERR_NO_CURRENT_RECORD {
            return Ok(rows);
        }
        check("JetMove", first)?;
        let mut buf = vec![0u8; 512];
        loop {
            let mut row: Vec<Cell> = Vec::with_capacity(ids.len());
            for id in &ids {
                let Some(id) = id else {
                    row.push(None);
                    continue;
                };
                let mut actual: u32 = 0;
                let mut code = (self.api.retrieve)(self.session, tid, *id, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut actual, 0, std::ptr::null_mut());
                if code == WRN_BUFFER_TRUNCATED {
                    if actual as usize > (64 << 20) {
                        return Err("a column value is unreasonably large".into());
                    }
                    buf.resize(actual as usize, 0);
                    code = (self.api.retrieve)(self.session, tid, *id, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut actual, 0, std::ptr::null_mut());
                }
                if code == WRN_COLUMN_NULL {
                    row.push(None);
                } else {
                    check("JetRetrieveColumn", code)?;
                    row.push(Some(buf[..(actual as usize).min(buf.len())].to_vec()));
                }
            }
            rows.push(row);
            if rows.len() >= MAX_ROWS {
                return Err(format!("more than {MAX_ROWS} rows"));
            }
            let next = (self.api.mv)(self.session, tid, 1, 0);
            if next == ERR_NO_CURRENT_RECORD {
                break;
            }
            check("JetMove", next)?;
        }
        Ok(rows)
    }
}

impl Drop for EseDb {
    fn drop(&mut self) {
        unsafe {
            if self.db_open {
                (self.api.close_db)(self.session, self.dbid, 0);
            }
            if let Some(p) = &self.attached {
                (self.api.detach)(self.session, p.as_ptr());
            }
            if self.has_session {
                (self.api.end_session)(self.session, 0);
            }
            // JetTerm is required for every created instance, even one whose initialisation failed: the engine terminates
            // the whole process if an instance is still alive when the DLL unloads. The DLL is never unloaded here.
            if self.instance != 0 {
                (self.api.term)(self.instance);
            }
        }
    }
}

/// Little-endian integer of 1, 2, 4 or 8 bytes (signed values are not needed: counters and ids are unsigned).
pub fn le_uint(b: &[u8]) -> Option<u64> {
    match b.len() {
        1 => Some(b[0] as u64),
        2 => Some(u16::from_le_bytes([b[0], b[1]]) as u64),
        4 => Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64),
        8 => Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])),
        _ => None,
    }
}

/// An ESE date/time column is an 8-byte OLE Automation date (days since 1899-12-30); returns Unix milliseconds.
pub fn ole_date_ms(b: &[u8]) -> Option<i64> {
    if b.len() != 8 {
        return None;
    }
    let d = f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    if !d.is_finite() {
        return None;
    }
    let ms = ((d - 25_569.0) * 86_400_000.0).round() as i64;
    (946_684_800_000..4_102_444_800_000).contains(&ms).then_some(ms) // 2000..2100
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_dates_decode() {
        assert_eq!(le_uint(&[0x34, 0x12]), Some(0x1234));
        assert_eq!(le_uint(&1_000_000u64.to_le_bytes()), Some(1_000_000));
        assert_eq!(le_uint(&[1, 2, 3]), None);
        // 2026-10-22 12:00:00 UTC = unix 1792670400 s -> OLE 46317.5
        let ole = (1_792_670_400_000f64 / 86_400_000.0 + 25_569.0).to_le_bytes();
        assert_eq!(ole_date_ms(&ole), Some(1_792_670_400_000));
        assert_eq!(ole_date_ms(&0f64.to_le_bytes()), None, "1899 is not a real SRUM time");
        assert_eq!(ole_date_ms(&f64::NAN.to_le_bytes()), None);
        assert_eq!(ole_date_ms(&[1, 2]), None);
    }
    // Deliberately no test that opens a damaged file in this process: the Windows engine can terminate the whole process
    // on corrupt data (it did, with a fail-fast fault, when tried). That is why every read runs in a helper process; the
    // integration test `a_damaged_srum_database_cannot_take_the_analyzer_down` covers it.
}
