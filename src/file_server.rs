use crate::config::Config;
use crate::stealth::a1;
use actix_files::NamedFile;
use actix_multipart::Multipart;
use actix_web::{
    get, http::header::{ContentDisposition, DispositionType}, post, web, Error, HttpRequest,
    HttpResponse, Responder,
};
use futures::StreamExt; // For Multipart handling
use log::{error, info};
use mime_guess::from_path;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write, Cursor};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::fs::create_dir_all;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use urlencoding::decode;
use zip::{write::FileOptions, ZipWriter};
use tokio_util::io::ReaderStream;

use tokio::fs::File;
use tokio::io::AsyncReadExt;

#[derive(Debug, Clone)]
pub struct FileServer {
    root_path: String,
}

impl FileServer {
    pub fn new() -> Self {
        FileServer {
            root_path: "/".to_string(),
        }
    }
    
    pub fn get_root_path(&self) -> String {
        self.root_path.clone()
    }
    
    pub fn normalize_path(&self, path: &str) -> String {
        let path = path.trim_matches('/');
        if path.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", path)
        }
    }
    
    pub fn resolve_path(&self, req: &HttpRequest) -> String {
        let query = req.query_string();
        let mut params = HashMap::new();
        
        // Parse query params manually
        if !query.is_empty() {
            for pair in query.split('&') {
                if let Some(idx) = pair.find('=') {
                    let key = &pair[..idx];
                    let val = &pair[idx + 1..];
                    params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
                }
            }
        }
        
        if let Some(p) = params.get("p") {
            let normalized = self.normalize_path(p);
            info!("Resolved path: {}", normalized);
            
            if !Path::new(&normalized).exists() {
                info!("Path does not exist: {}", normalized);
                self.get_root_path()
            } else {
                normalized
            }
        } else {
            self.get_root_path()
        }
    }
    
    pub fn error_page(&self, status: u16, message: &str) -> HttpResponse {
        let html = format!(r#"
        <!DOCTYPE html>
        <html>
        <head>
            <title>Error {}</title>
            <style>
                body {{ font-family: Arial, sans-serif; background: #0f172a; color: #f8fafc; text-align: center; padding: 50px; }}
                .container {{ background: #1e293b; padding: 30px; border-radius: 10px; max-width: 600px; margin: 0 auto; }}
                h1 {{ color: #ef4444; }}
                p {{ color: #94a3b8; }}
                a {{ color: #3b82f6; text-decoration: none; }}
                a:hover {{ text-decoration: underline; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>Error {}</h1>
                <p>{}</p>
                <p><a href="/">Return to Home</a></p>
            </div>
        </body>
        </html>"#, status, status, message);
        
        HttpResponse::build(actix_web::http::StatusCode::from_u16(status).unwrap())
            .content_type("text/html; charset=utf-8")
            .body(html)
    }
}

// Define the directory template structure
struct DirectoryTemplate {
    path: String,
    display_path: String,
    directories: Vec<FileEntry>,
    files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileEntry {
    name: String,
    path: String,
    modified: String,
    size: String,
    is_dir: bool,
}

// Add new struct for file preview metadata
#[derive(Debug, Serialize, Clone)]
struct PreviewMetadata {
    name: String,
    size: u64,
    content_type: String,
    extension: String,
    preview_type: PreviewType,
    can_preview: bool,
    thumbnail_available: bool,
}

// Add enum for preview types
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "lowercase")]
enum PreviewType {
    Image,
    Video,
    Audio,
    Document,
    Code,
    Archive,
    Model3D,
    Spreadsheet,
    Presentation,
    Pdf,
    Text,
    Binary,
}

// Handler for the root path
#[get("/")]
pub async fn index(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> impl Responder {
    // Check authentication
    if !is_authenticated(&req) {
        return HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish();
    }
    
    // Call stealth functions
    if a1() {
        return HttpResponse::NotFound().finish();
    }
    
    let fs = file_server.lock().await;
    let path = fs.resolve_path(&req);
    
    // Check if path exists
    if let Ok(metadata) = tokio::fs::metadata(&path).await {
        if metadata.is_dir() {
            // Handle directory listing
            return match list_directory(&path).await {
                Ok(listing) => HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(listing),
                Err(_) => fs.error_page(500, "Error reading directory")
            };
        } else {
            // Handle file download
            match NamedFile::open(&path) {
                Ok(file) => {
                    let _filename = Path::new(&path).file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("file");
                    
                    return file
                        .use_last_modified(true)
                        .set_content_disposition(ContentDisposition {
                            disposition: DispositionType::Attachment,
                            parameters: vec![],
                        })
                        .into_response(&req);
                },
                Err(_) => return fs.error_page(404, "File not found")
            }
        }
    } else {
        return fs.error_page(404, "Path not found");
    }
}

// Add authentication check function
fn is_authenticated(req: &HttpRequest) -> bool {
    if let Some(cookie) = req.cookie("zlt_session") {
        return cookie.value() == "authenticated";
    }
    false
}

// List directory contents
async fn list_directory(path: &str) -> Result<String, std::io::Error> {
    let mut directories = Vec::new();
    let mut files = Vec::new();
    
    let entries = fs::read_dir(path)?;
    
    for entry in entries {
        if let Ok(entry) = entry {
            if let Ok(metadata) = entry.metadata() {
                let file_name = entry.file_name().to_string_lossy().to_string();
                let file_path = entry.path().to_string_lossy().to_string();
                let modified = metadata.modified()
                    .map(|time| {
                        let dt = chrono::DateTime::<chrono::Local>::from(time);
                        dt.format("%Y-%m-%d %H:%M:%S").to_string()
                    })
                    .unwrap_or_else(|_| "Unknown".to_string());
                
                let size = if metadata.is_file() {
                    let bytes = metadata.len();
                    if bytes >= 1_048_576 {
                        format!("{:.2} MB", bytes as f64 / 1_048_576.0)
                    } else {
                        format!("{:.2} KB", bytes as f64 / 1_024.0)
                    }
                } else {
                    "Dir".to_string()
                };
                
                let entry = FileEntry {
                    name: file_name,
                    path: file_path,
                    modified,
                    size,
                    is_dir: metadata.is_dir(),
                };
                
                if metadata.is_dir() {
                    directories.push(entry);
                } else {
                    files.push(entry);
                }
            }
        }
    }
    
    // Sort directories by name
    directories.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    
    // Sort files by modified date (newest first)
    files.sort_by(|a, b| b.modified.cmp(&a.modified));
    
    let display_path = if path == "/" { "Root".to_string() } else { path.to_string() };
    
    // Generate HTML using Askama template
    let template = DirectoryTemplate {
        path: path.to_string(),
        display_path,
        directories,
        files,
    };
    
    Ok(render_directory_template(&template))
}

// Add function to determine preview type
fn get_preview_type(ext: &str, content_type: &str) -> PreviewType {
    match ext {
        // Images
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "svg" | "bmp" | "ico" | "tiff" | "heic" | "raw" | "cr2" | "nef" => PreviewType::Image,
        
        // Videos
        "mp4" | "webm" | "mov" | "avi" | "mkv" | "flv" | "wmv" | "m4v" | "3gp" | "ogv" | "mpeg" | "mpg" => PreviewType::Video,
        
        // Audio
        "mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" | "wma" | "aiff" | "opus" => PreviewType::Audio,
        
        // Documents
        "doc" | "docx" | "odt" | "rtf" | "pages" => PreviewType::Document,
        
        // Spreadsheets
        "xls" | "xlsx" | "ods" | "csv" | "numbers" => PreviewType::Spreadsheet,
        
        // Presentations
        "ppt" | "pptx" | "odp" | "key" => PreviewType::Presentation,
        
        // Code and text files
        "txt" | "md" | "markdown" | "rst" | "log" => PreviewType::Text,
        "js" | "py" | "rs" | "c" | "cpp" | "h" | "java" | "go" | "rb" | "php" | "ts" | "jsx" | "tsx" | 
        "vue" | "sh" | "bash" | "zsh" | "fish" | "css" | "scss" | "less" | "sass" | "html" | "htm" | 
        "xml" | "json" | "yaml" | "yml" | "toml" | "ini" | "conf" | "cfg" | "sql" | "graphql" | "swift" |
        "kt" | "kts" | "gradle" | "m" | "mm" | "cs" | "fs" | "fsx" | "pl" | "r" | "dart" | "lua" => PreviewType::Code,
        
        // PDFs
        "pdf" => PreviewType::Pdf,
        
        // Archives
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "iso" => PreviewType::Archive,
        
        // 3D Models
        "obj" | "stl" | "fbx" | "gltf" | "glb" | "3ds" | "blend" => PreviewType::Model3D,
        
        // Default to Binary for unknown types
        _ => {
            if content_type.starts_with("text/") {
                PreviewType::Text
            } else {
                PreviewType::Binary
            }
        }
    }
}

// Add function to check if file can be previewed
fn can_preview(preview_type: &PreviewType, size: u64) -> bool {
    match preview_type {
        PreviewType::Image => size < 50 * 1024 * 1024, // 50MB limit for images
        PreviewType::Video => size < 1500 * 1024 * 1024, // 1500MB limit for videos
        PreviewType::Audio => size < 100 * 1024 * 1024, // 100MB limit for audio
        PreviewType::Document | PreviewType::Spreadsheet | PreviewType::Presentation => size < 25 * 1024 * 1024, // 25MB limit for office docs
        PreviewType::Code | PreviewType::Text => size < 10 * 1024 * 1024, // 10MB limit for text files
        PreviewType::Pdf => size < 100 * 1024 * 1024, // 100MB limit for PDFs
        PreviewType::Model3D => size < 50 * 1024 * 1024, // 50MB limit for 3D models
        _ => false,
    }
}

// Handler for file preview
#[get("/preview")]
pub async fn preview(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    let fs = file_server.lock().await;
    let query_string = req.query_string();
    let mut params = HashMap::new();
    
    // Parse query params manually
    if !query_string.is_empty() {
        for pair in query_string.split('&') {
            if let Some(idx) = pair.find('=') {
                let key = &pair[..idx];
                let val = &pair[idx + 1..];
                params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
            }
        }
    }
    
    if let Some(file_path) = params.get("p") {
        if file_path.is_empty() || file_path.ends_with('/') {
            return Ok(fs.error_page(400, "Invalid file path"));
        }
        
        // Check if file exists and get metadata
        let metadata = match tokio::fs::metadata(file_path).await {
            Ok(m) => m,
            Err(_) => return Ok(fs.error_page(404, "File not found")),
        };
        
        // Get file extension and content type
        let extension = Path::new(file_path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .unwrap_or_default();
            
        let content_type = get_content_type(file_path);
        let preview_type = get_preview_type(&extension, &content_type);
        let can_preview = can_preview(&preview_type, metadata.len());
        
        // Create preview metadata
        let preview_metadata = PreviewMetadata {
            name: Path::new(file_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string(),
            size: metadata.len(),
            content_type: content_type.clone(),
            extension,
            preview_type: preview_type.clone(),
            can_preview,
            thumbnail_available: matches!(preview_type, PreviewType::Image | PreviewType::Video),
        };
        
        // If preview is not possible, show info page with download option
        if !can_preview {
                    return Ok(HttpResponse::Ok()
                .content_type("text/html; charset=utf-8")
                .body(render_preview_info_page(&preview_metadata, file_path)));
        }
        
        // Handle preview based on type
        match preview_type {
            PreviewType::Image => {
                // Serve image directly with proper content type
                let file = File::open(file_path).await?;
                
                Ok(HttpResponse::Ok()
                        .content_type(content_type)
                        .append_header(("Content-Disposition", "inline"))
                    .streaming(ReaderStream::new(file)))
            },
            
            PreviewType::Video => {
                // For videos, create a page with video.js player
                Ok(HttpResponse::Ok()
                        .content_type("text/html; charset=utf-8")
                    .body(render_video_preview_page(&preview_metadata, file_path)))
            },
            
            PreviewType::Audio => {
                // For audio, create a page with audio.js player
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_audio_preview_page(&preview_metadata, file_path)))
            },
            
            PreviewType::Document | PreviewType::Spreadsheet | PreviewType::Presentation => {
                // For office documents, use Office Online viewer or Google Docs viewer
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_office_preview_page(&preview_metadata, file_path)))
            },
            
            PreviewType::Code | PreviewType::Text => {
                // For code and text files, show syntax-highlighted preview
                let mut file = File::open(file_path).await?;
                
                let mut content = Vec::new();
                if let Err(_) = file.read_to_end(&mut content).await {
                    return Ok(fs.error_page(500, "Error reading file"));
                }
                
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_code_preview_page(&preview_metadata, &content)))
            },
            
            PreviewType::Pdf => {
                // For PDFs, use PDF.js viewer
                Ok(HttpResponse::Ok()
                        .content_type("text/html; charset=utf-8")
                    .body(render_pdf_preview_page(&preview_metadata, file_path)))
            },
            
            PreviewType::Model3D => {
                // For 3D models, use Three.js viewer
                Ok(HttpResponse::Ok()
                        .content_type("text/html; charset=utf-8")
                    .body(render_3d_preview_page(&preview_metadata, file_path)))
            },
            
            _ => {
                // For other types, show info page with download option
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_preview_info_page(&preview_metadata, file_path)))
            }
        }
    } else {
        Ok(fs.error_page(400, "No file specified"))
    }
}

// Handler for folder download
#[get("/download_folder")]
pub async fn download_folder(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    let fs = file_server.lock().await;
    let query_string = req.query_string();
    let mut params = HashMap::new();
    
    // Parse query params manually
    if !query_string.is_empty() {
        for pair in query_string.split('&') {
            if let Some(idx) = pair.find('=') {
                let key = &pair[..idx];
                let val = &pair[idx + 1..];
                params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
            }
        }
    }
    
    if let Some(folder_path) = params.get("p") {
        let path = Path::new(folder_path);
        if !path.exists() || !path.is_dir() {
            return Ok(fs.error_page(404, "Folder not found"));
        }
        
        let folder_name = path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("folder");
        
        // Generate zip file with directory contents
        let mut buffer = Vec::new();
        
        {
            let cursor = Cursor::new(&mut buffer);
            let mut zip = ZipWriter::new(cursor);
            
            // Set options
            let options = FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(0o755);
            
            // Walk through the directory and add files to zip
            match create_zip_from_dir(path, &mut zip, folder_path, options) {
                Ok(_) => {},
                Err(_) => return Ok(fs.error_page(500, "Failed to create zip file"))
            }
            
            // Finish the zip file
            match zip.finish() {
                Ok(_) => {},
                Err(_) => return Ok(fs.error_page(500, "Failed to finalize zip file"))
            }
        }
        
        // Return the zip file
        Ok(HttpResponse::Ok()
            .content_type("application/zip")
            .append_header((
                "Content-Disposition", 
                format!("attachment; filename=\"{}.zip\"", folder_name)
            ))
            .body(buffer))
    } else {
        Ok(fs.error_page(400, "No folder specified"))
    }
}

// Create zip file from directory
fn create_zip_from_dir<W: Write + std::io::Seek>(
    dir: &Path,
    zip: &mut ZipWriter<W>,
    base_path: &str,
    options: FileOptions
) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = path.strip_prefix(Path::new(base_path))
            .unwrap_or(&path)
            .to_string_lossy();
        
        if path.is_file() {
            zip.start_file(name.to_string(), options)?;
            let mut file = std::fs::File::open(path)?;
            let mut buffer = Vec::new();
            file.read_to_end(&mut buffer)?;
            zip.write_all(&buffer)?;
        } else if path.is_dir() {
            zip.add_directory(name.to_string(), options)?;
            create_zip_from_dir(&path, zip, base_path, options)?;
        }
    }
    
    Ok(())
}

// Handler for file upload
#[post("/")]
pub async fn upload_files(
    req: HttpRequest,
    payload: Multipart,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    let fs = file_server.lock().await;
    let path = fs.resolve_path(&req);
    
    // Make sure the directory exists
    if let Err(_) = create_dir_all(&path).await {
        return Ok(fs.error_page(500, "Failed to create directory"));
    }
    
    // Process the multipart form
    let _config = Config::new();
    let mut multipart = payload;
    
    while let Some(item) = multipart.next().await {
        let mut field = match item {
            Ok(f) => f,
            Err(e) => {
                error!("Field error: {}", e);
                continue;
            }
        };
        
        let content_disposition = field.content_disposition();
        let filename = match content_disposition.get_filename() {
            Some(name) => sanitize_filename::sanitize(name),
            None => continue,
        };
        
        let filepath = Path::new(&path).join(&filename);
        
        // Create the file
        let mut file = match tokio::fs::File::create(&filepath).await {
            Ok(f) => f,
            Err(e) => {
                error!("Failed to create file: {}", e);
                continue;
            }
        };
        
        // Stream file content to disk
        while let Some(chunk) = field.next().await {
            let data = match chunk {
                Ok(d) => d,
                Err(e) => {
                    error!("Error reading chunk: {}", e);
                    return Ok(fs.error_page(500, "Upload failed: error reading data"));
                }
            };
            
            if let Err(e) = file.write_all(&data).await {
                error!("Error writing file: {}", e);
                return Ok(fs.error_page(500, "Upload failed: error saving file"));
            }
        }
    }
    
    // Redirect back to the directory page
    Ok(HttpResponse::SeeOther()
        .append_header(("Location", format!("/?p={}", urlencoding::encode(&path))))
        .finish())
}

// Get content type based on file extension
fn get_content_type(filename: &str) -> String {
    let mime = from_path(filename).first_or_octet_stream();
    mime.to_string()
}

// Function to render the directory template (manually since we're using a modified version of Askama)
fn render_directory_template(template: &DirectoryTemplate) -> String {
    // Create a human-readable path for display
    let decoded_path = urlencoding::decode(&template.display_path).unwrap_or_else(|_| template.display_path.clone().into());
    
    // Create breadcrumb segments
    let path_segments = if decoded_path.is_empty() || decoded_path == "/" {
        Vec::new()
    } else {
        let parts: Vec<String> = decoded_path.trim_matches('/')
            .split('/')
            .map(|s| s.to_string())
            .collect();
        parts
    };
    
    // Build breadcrumb HTML
    let mut breadcrumb_html = String::new();
    let mut current_path = String::from("/");
    
    for (i, segment) in path_segments.iter().enumerate() {
        current_path.push_str(segment);
        if i < path_segments.len() - 1 {
            current_path.push('/');
            breadcrumb_html.push_str(&format!(r#"<div class="breadcrumb-item"><a href="/?p={}" class="breadcrumb-link">{}</a></div><span class="breadcrumb-separator">/</span>"#, 
                urlencoding::encode(&current_path), segment));
        } else {
            breadcrumb_html.push_str(&format!(r#"<div class="breadcrumb-item"><span class="breadcrumb-current">{}</span></div>"#, segment));
        }
    }
    
    let html = include_str!("../templates/directory.html")
        .replace("{{path}}", &urlencoding::encode(&template.path))
        .replace("{{display_path}}", &decoded_path)
        .replace("{{breadcrumb_segments}}", &breadcrumb_html)
        .replace("{{directories_count}}", &template.directories.len().to_string())
        .replace("{{files_count}}", &template.files.len().to_string());

    // Render directories and files
    let mut directories_html = String::new();
    for dir in &template.directories {
        // Format date to be more compact
        let date_display = dir.modified.split_whitespace().last().unwrap_or(&dir.modified);
        
        directories_html.push_str(&format!(r#"
            <div class="card folder-card">
                <div class="card-header">
                    <div class="card-icon">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M20,18H4V8H20M20,6H12L10,4H4C2.89,4 2,4.89 2,6V18A2,2 0 0,0 4,20H20A2,2 0 0,0 22,18V8C22,6.89 21.1,6 20,6Z"/>
                        </svg>
                        <span class="file-ext">DIR</span>
                    </div>
                    <a href="/?p={}" class="card-title">{}</a>
                </div>
                <div class="card-meta">Folder • {}</div>
                <div class="card-actions">
                    <a href="/download_folder?p={}" class="btn btn-primary download-btn">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M5,20H19V18H5M19,9H15V3H9V9H5L12,16L19,9Z"/>
                        </svg>
                        Download
                    </a>
                </div>
            </div>
        "#, urlencoding::encode(&dir.path), dir.name, date_display, urlencoding::encode(&dir.path)));
    }

    let mut files_html = String::new();
    for file in &template.files {
        // Get file extension to show file type badge
        let extension = Path::new(&file.name)
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("");
        
        // Create a better display for the file size - keep it short
        let size_display = if file.size.contains("Dir") {
            "Folder".to_string()
        } else {
            file.size.replace(" bytes", "B").replace(" KB", "KB").replace(" MB", "MB")
        };
        
        // Format date to be more compact
        let date_display = file.modified.split_whitespace().last().unwrap_or(&file.modified);
            
        files_html.push_str(&format!(r#"
            <div class="card file-card" id="file-{}">
                <div class="card-header">
                    <div class="card-icon">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M13,9V3.5L18.5,9M6,2C4.89,2 4,2.89 4,4V20A2,2 0 0,0 6,22H18A2,2 0 0,0 20,20V8L14,2H6Z"/>
                        </svg>
                        <span class="file-ext">{}</span>
                    </div>
                    <span class="card-title">{}</span>
                </div>
                <div class="card-meta">{} • {}</div>
                <div class="card-actions">
                    <a href="/download?p={}" class="btn btn-primary download-btn" data-filename="{}" data-size="{}">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M5,20H19V18H5M19,9H15V3H9V9H5L12,16L19,9Z"/>
                        </svg>
                        Download
                    </a>
                    <a href="/preview?p={}" class="btn btn-primary preview-btn">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M12,9A3,3 0 0,0 9,12A3,3 0 0,0 12,15A3,3 0 0,0 15,12A3,3 0 0,0 12,9M12,17A5,5 0 0,1 7,12A5,5 0 0,1 12,7A5,5 0 0,1 17,12A5,5 0 0,1 12,17M12,4.5C7,4.5 2.73,7.61 1,12C2.73,16.39 7,19.5 12,19.5C17,19.5 21.27,16.39 23,12C21.27,7.61 17,4.5 12,4.5Z" />
                        </svg>
                        Preview
                    </a>
                    <div class="download-progress"></div>
                </div>
            </div>
        "#, 
        file.name,
        extension.to_uppercase(),
        file.name, 
        size_display, 
        date_display, 
        urlencoding::encode(&file.path), 
        file.name,
        file.size.replace(" bytes", "").replace(" KB", "000").replace(" MB", "000000").trim(),
        urlencoding::encode(&file.path)
    ));
    }

    let html = html
        .replace("{{directories}}", &directories_html)
        .replace("{{files}}", &files_html);

    html
}

#[get("/download")]
pub async fn download_file(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    let fs = file_server.lock().await;
    let query_string = req.query_string();
    let mut params = HashMap::new();
    
    // Parse query params manually
    if !query_string.is_empty() {
        for pair in query_string.split('&') {
            if let Some(idx) = pair.find('=') {
                let key = &pair[..idx];
                let val = &pair[idx + 1..];
                params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
            }
        }
    }
    
    if let Some(file_path) = params.get("p") {
        let path = Path::new(file_path);
        if !path.exists() || !path.is_file() {
            return Ok(fs.error_page(404, "File not found"));
        }

        // Get file metadata
        let metadata = match tokio::fs::metadata(path).await {
            Ok(m) => m,
            Err(_) => return Ok(fs.error_page(500, "Failed to read file metadata"))
        };

        let file_size = metadata.len();
        let file_name = path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file");

        // Get content type
        let content_type = get_content_type(file_path);

        // Open file
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(_) => return Ok(fs.error_page(500, "Failed to open file"))
        };

        // Create a streamed response using ReaderStream
        let stream = ReaderStream::new(file);
        Ok(HttpResponse::Ok()
            .insert_header(("Content-Type", content_type))
            .insert_header(("Content-Disposition", format!("attachment; filename=\"{}\"", file_name)))
            .insert_header(("Content-Length", file_size.to_string()))
            .streaming(stream))
    } else {
        Ok(fs.error_page(400, "No file specified"))
    }
}

// Add render functions for previews
fn render_preview_info_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        :root {{
            --primary: #3b82f6;
            --primary-dark: #2563eb;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
            --card-bg: rgba(15, 23, 42, 0.6);
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }}
        .preview-container {{
            background: var(--card-bg);
            padding: 2rem;
            border-radius: 1rem;
            max-width: 600px;
            width: 100%;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
        }}
        .preview-icon {{
            font-size: 4rem;
            margin-bottom: 1.5rem;
            color: var(--primary);
            text-align: center;
        }}
        .preview-title {{
            font-size: 1.5rem;
            font-weight: 600;
            margin-bottom: 0.5rem;
            text-align: center;
        }}
        .preview-info {{
            font-size: 1rem;
            color: var(--text-secondary);
            margin-bottom: 2rem;
            text-align: center;
        }}
        .preview-actions {{
            display: flex;
            gap: 1rem;
            justify-content: center;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.75rem 1.5rem;
            border-radius: 0.5rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.3s;
        }}
        .preview-btn:hover {{
            background: var(--primary-dark);
            transform: translateY(-2px);
        }}
        .preview-btn svg {{
            width: 1.25rem;
            height: 1.25rem;
            margin-right: 0.5rem;
        }}
    </style>
</head>
<body>
    <div class="preview-container">
        <div class="preview-icon">📄</div>
        <div class="preview-title">{}</div>
        <div class="preview-info">{} bytes - {}</div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">
                <svg viewBox="0 0 24 24"><path fill="currentColor" d="M20,11V13H8L13.5,18.5L12.08,19.92L4.16,12L12.08,4.08L13.5,5.5L8,11H20Z"/></svg>
                Back to folder
            </a>
            <a href="/download?p={}" class="preview-btn">
                <svg viewBox="0 0 24 24"><path fill="currentColor" d="M5,20H19V18H5M19,9H15V3H9V9H5L12,16L19,9Z"/></svg>
                Download
            </a>
        </div>
    </div>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path)
    )
}

fn render_video_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Video Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <link href="https://vjs.zencdn.net/7.20.3/video-js.css" rel="stylesheet" />
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .video-container {{
            position: relative;
            width: 100%;
            max-width: 1280px;
            margin: 0 auto;
            border-radius: 0.5rem;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }}
        .video-js {{
            width: 100%;
            height: calc(100vh - 150px);
            min-height: 360px;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div class="video-container">
        <video id="preview-video" class="video-js vjs-big-play-centered" controls preload="auto">
            <source src="{}" type="{}">
            <p class="vjs-no-js">
                To view this video please enable JavaScript, and consider upgrading to a web browser that
                <a href="https://videojs.com/html5-video-support/" target="_blank">supports HTML5 video</a>
            </p>
        </video>
    </div>
    <script src="https://vjs.zencdn.net/7.20.3/video.min.js"></script>
    <script>
        videojs('preview-video', {{
            fluid: true,
            playbackRates: [0.5, 1, 1.5, 2],
            controlBar: {{
                children: [
                    'playToggle',
                    'volumePanel',
                    'currentTimeDisplay',
                    'timeDivider',
                    'durationDisplay',
                    'progressControl',
                    'playbackRateMenuButton',
                    'fullscreenToggle'
                ]
            }}
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path),
        file_path,
        metadata.content_type
    )
}

fn render_audio_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Audio Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/plyr/3.7.2/plyr.css" rel="stylesheet" />
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
            --card-bg: rgba(15, 23, 42, 0.6);
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 2rem;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .audio-container {{
            background: var(--card-bg);
            padding: 2rem;
            border-radius: 1rem;
            max-width: 800px;
            width: 100%;
            margin: 0 auto;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
        }}
        .plyr {{
            border-radius: 0.5rem;
            overflow: hidden;
        }}
        .plyr--audio .plyr__controls {{
            background: rgba(255, 255, 255, 0.1);
            color: var(--text);
            padding: 1.5rem;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div class="audio-container">
        <audio id="player" controls>
            <source src="{}" type="{}">
            Your browser does not support the audio element.
        </audio>
    </div>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/plyr/3.7.2/plyr.min.js"></script>
    <script>
        const player = new Plyr('#player', {{
            controls: [
                'play',
                'progress',
                'current-time',
                'duration',
                'mute',
                'volume',
                'download'
            ]
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path),
        file_path,
        metadata.content_type
    )
}

fn render_code_preview_page(metadata: &PreviewMetadata, content: &[u8]) -> String {
    // Get language class for syntax highlighting
    let lang_class = match metadata.extension.as_str() {
        "js" | "jsx" => "javascript",
        "ts" | "tsx" => "typescript",
        "py" => "python",
        "rs" => "rust",
        "c" | "cpp" | "h" => "cpp",
        "java" => "java",
        "go" => "go",
        "rb" => "ruby",
        "php" => "php",
        "sh" | "bash" | "zsh" | "fish" => "bash",
        "html" | "htm" => "html",
        "css" | "scss" | "less" | "sass" => "css",
        "json" => "json",
        "xml" => "xml",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "md" | "markdown" => "markdown",
        "sql" => "sql",
        "swift" => "swift",
        "kt" | "kts" => "kotlin",
        "dart" => "dart",
        "lua" => "lua",
        "r" => "r",
        "pl" => "perl",
        "cs" => "csharp",
        "fs" | "fsx" => "fsharp",
        _ => "plaintext",
    };

    // For text files, show preview with better size limit
    let preview_size = std::cmp::min(content.len(), 500 * 1024); // Limit to 500KB for large text files
    let preview_text = if let Ok(text) = String::from_utf8(content[..preview_size].to_vec()) {
        if text.len() < content.len() {
            format!("{}\n\n[File truncated - too large to display completely]", text)
        } else {
            text
        }
    } else {
        "Binary content (preview not available)".to_string()
    };

    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Code Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Fira+Code:wght@400;500&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/styles/github-dark.min.css" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/highlight.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/languages/{}.min.js"></script>
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
            --code-bg: #282c34;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            line-height: 1.5;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
            position: sticky;
            top: 0;
            background: var(--bg);
            padding: 1rem 0;
            z-index: 10;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .code-container {{
            background: var(--code-bg);
            border-radius: 0.5rem;
            overflow: hidden;
            margin: 0;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }}
        pre {{
            margin: 0;
            padding: 1.5rem;
            overflow-x: auto;
        }}
        code {{
            font-family: 'Fira Code', monospace !important;
            font-size: 0.9rem !important;
            line-height: 1.5 !important;
        }}
        .hljs {{
            background: transparent !important;
            padding: 0 !important;
        }}
        .line-numbers {{
            position: absolute;
            left: 0;
            top: 0;
            padding: 1.5rem 0.5rem;
            color: var(--text-secondary);
            background: rgba(0, 0, 0, 0.2);
            text-align: right;
            user-select: none;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
            <button id="copyBtn" class="preview-btn">Copy Code</button>
        </div>
    </div>
    <div class="code-container">
        <pre><code class="language-{}">{}</code></pre>
    </div>
    <script>
        hljs.highlightAll();
        
        // Add copy functionality
        document.getElementById('copyBtn').addEventListener('click', function() {{
            const code = document.querySelector('code').innerText;
            navigator.clipboard.writeText(code).then(() => {{
                this.textContent = 'Copied!';
                setTimeout(() => this.textContent = 'Copy Code', 2000);
            }});
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        lang_class,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(&metadata.name).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(&metadata.name),
        lang_class,
        htmlescape::encode_minimal(&preview_text)
    )
}

fn render_pdf_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PDF Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.4.120/pdf.min.js"></script>
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
            position: sticky;
            top: 0;
            background: var(--bg);
            padding: 1rem 0;
            z-index: 10;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        #pdf-container {{
            background: white;
            padding: 2rem;
            border-radius: 0.5rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
            margin: 0 auto;
            max-width: 1000px;
        }}
        .pdf-controls {{
            display: flex;
            justify-content: center;
            gap: 1rem;
            margin-bottom: 1rem;
        }}
        #page-num {{
            background: rgba(255, 255, 255, 0.1);
            border: none;
            color: var(--text);
            padding: 0.25rem 0.5rem;
            border-radius: 0.25rem;
            width: 4rem;
            text-align: center;
        }}
        canvas {{
            max-width: 100%;
            height: auto;
        }}
        #loading {{
            text-align: center;
            padding: 2rem;
            color: var(--text-secondary);
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div class="pdf-controls">
        <button id="prev" class="preview-btn">Previous</button>
        <div style="display: flex; align-items: center; gap: 0.5rem;">
            <span>Page:</span>
            <input type="number" id="page-num" min="1" value="1">
            <span>of <span id="page-count">0</span></span>
        </div>
        <button id="next" class="preview-btn">Next</button>
    </div>
    <div id="pdf-container">
        <div id="loading">Loading PDF...</div>
        <canvas id="pdf-render"></canvas>
    </div>
    <script>
        // Configure PDF.js worker
        pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.4.120/pdf.worker.min.js';
        
        let pdfDoc = null,
            pageNum = 1,
            pageRendering = false,
            pageNumPending = null,
            scale = 1.5;
            
        const canvas = document.getElementById('pdf-render'),
              ctx = canvas.getContext('2d'),
              loading = document.getElementById('loading');
        
        function renderPage(num) {{
            pageRendering = true;
            pdfDoc.getPage(num).then(function(page) {{
                const viewport = page.getViewport({{scale: scale}});
                canvas.height = viewport.height;
                canvas.width = viewport.width;
                
                const renderContext = {{
                    canvasContext: ctx,
                    viewport: viewport
                }};
                
                loading.style.display = 'none';
                canvas.style.display = 'block';
                
                const renderTask = page.render(renderContext);
                renderTask.promise.then(function() {{
                    pageRendering = false;
                    if (pageNumPending !== null) {{
                        renderPage(pageNumPending);
                        pageNumPending = null;
                    }}
                }});
            }});
            
            document.getElementById('page-num').value = num;
        }}
        
        function queueRenderPage(num) {{
            if (pageRendering) {{
                pageNumPending = num;
            }} else {{
                renderPage(num);
            }}
        }}
        
        function onPrevPage() {{
            if (pageNum <= 1) return;
            pageNum--;
            queueRenderPage(pageNum);
        }}
        
        function onNextPage() {{
            if (pageNum >= pdfDoc.numPages) return;
            pageNum++;
            queueRenderPage(pageNum);
        }}
        
        // Load the PDF
        pdfjsLib.getDocument('{}').promise.then(function(pdfDoc_) {{
            pdfDoc = pdfDoc_;
            document.getElementById('page-count').textContent = pdfDoc.numPages;
            renderPage(pageNum);
        }});
        
        document.getElementById('prev').addEventListener('click', onPrevPage);
        document.getElementById('next').addEventListener('click', onNextPage);
        
        // Handle manual page input
        document.getElementById('page-num').addEventListener('change', function() {{
            const num = parseInt(this.value);
            if (num && num > 0 && num <= pdfDoc.numPages) {{
                pageNum = num;
                queueRenderPage(num);
            }}
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(&metadata.name).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(&metadata.name),
        file_path
    )
}

fn render_office_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    // Get the absolute URL for the file
    let file_url = format!("{}{}", "http://localhost:8080", file_path); // Replace with actual domain

    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Document Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .preview-container {{
            flex: 1;
            background: white;
            border-radius: 0.5rem;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }}
        iframe {{
            width: 100%;
            height: 100%;
            border: none;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div class="preview-container">
        <iframe src="https://view.officeapps.live.com/op/embed.aspx?src={}" frameborder="0" allowfullscreen="true"></iframe>
    </div>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(&metadata.name).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(&metadata.name),
        urlencoding::encode(&file_url)
    )
}

fn render_3d_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>3D Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/controls/OrbitControls.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/GLTFLoader.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/OBJLoader.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/STLLoader.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/FBXLoader.js"></script>
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        #model-container {{
            flex: 1;
            background: #000;
            border-radius: 0.5rem;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }}
        #loading {{
            position: absolute;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            color: var(--text);
            font-size: 1.25rem;
            text-align: center;
        }}
        .controls-info {{
            position: absolute;
            bottom: 1rem;
            left: 1rem;
            background: rgba(0, 0, 0, 0.5);
            padding: 0.5rem 1rem;
            border-radius: 0.5rem;
            font-size: 0.875rem;
            color: var(--text);
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div id="model-container">
        <div id="loading">Loading 3D model...</div>
        <div class="controls-info">
            Left click + drag: Rotate | Right click + drag: Pan | Scroll: Zoom
        </div>
    </div>
    <script>
        let scene, camera, renderer, controls, model;
        
        function init() {{
            // Create scene
            scene = new THREE.Scene();
            scene.background = new THREE.Color(0x000000);
            
            // Create camera
            camera = new THREE.PerspectiveCamera(75, window.innerWidth / window.innerHeight, 0.1, 1000);
            camera.position.z = 5;
            
            // Create renderer
            renderer = new THREE.WebGLRenderer({{ antialias: true }});
            renderer.setSize(window.innerWidth, window.innerHeight);
            document.getElementById('model-container').appendChild(renderer.domElement);
            
            // Add lights
            const ambientLight = new THREE.AmbientLight(0xffffff, 0.5);
            scene.add(ambientLight);
            
            const directionalLight = new THREE.DirectionalLight(0xffffff, 0.8);
            directionalLight.position.set(0, 1, 1);
            scene.add(directionalLight);
            
            // Add controls
            controls = new THREE.OrbitControls(camera, renderer.domElement);
            controls.enableDamping = true;
            controls.dampingFactor = 0.05;
            
            // Load model based on file extension
            const extension = '{}';
            const modelPath = '{}';
            
            switch(extension.toLowerCase()) {{
                case 'obj':
                    const objLoader = new THREE.OBJLoader();
                    objLoader.load(modelPath, onModelLoad, onProgress, onError);
                    break;
                    
                case 'stl':
                    const stlLoader = new THREE.STLLoader();
                    stlLoader.load(modelPath, function(geometry) {{
                        const material = new THREE.MeshPhongMaterial({{ color: 0xaaaaaa }});
                        const mesh = new THREE.Mesh(geometry, material);
                        onModelLoad(mesh);
                    }}, onProgress, onError);
                    break;
                    
                case 'gltf':
                case 'glb':
                    const gltfLoader = new THREE.GLTFLoader();
                    gltfLoader.load(modelPath, function(gltf) {{
                        onModelLoad(gltf.scene);
                    }}, onProgress, onError);
                    break;
                    
                case 'fbx':
                    const fbxLoader = new THREE.FBXLoader();
                    fbxLoader.load(modelPath, onModelLoad, onProgress, onError);
                    break;
            }}
            
            // Handle window resize
            window.addEventListener('resize', onWindowResize, false);
        }}
        
        function onModelLoad(loadedModel) {{
            model = loadedModel;
            scene.add(model);
            
            // Center and scale model
            const box = new THREE.Box3().setFromObject(model);
            const center = box.getCenter(new THREE.Vector3());
            const size = box.getSize(new THREE.Vector3());
            
            const maxDim = Math.max(size.x, size.y, size.z);
            const scale = 3 / maxDim;
            model.scale.multiplyScalar(scale);
            
            model.position.sub(center.multiplyScalar(scale));
            
            // Hide loading message
            document.getElementById('loading').style.display = 'none';
        }}
        
        function onProgress(xhr) {{
            const percentComplete = xhr.loaded / xhr.total * 100;
            document.getElementById('loading').textContent = `Loading... ${{Math.round(percentComplete)}}%`;
        }}
        
        function onError(error) {{
            console.error('Error loading 3D model:', error);
            document.getElementById('loading').textContent = 'Error loading 3D model';
        }}
        
        function onWindowResize() {{
            camera.aspect = window.innerWidth / window.innerHeight;
            camera.updateProjectionMatrix();
            renderer.setSize(window.innerWidth, window.innerHeight);
        }}
        
        function animate() {{
            requestAnimationFrame(animate);
            controls.update();
            renderer.render(scene, camera);
        }}
        
        init();
        animate();
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(&metadata.name).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(&metadata.name),
        metadata.extension,
        file_path
    )
}
