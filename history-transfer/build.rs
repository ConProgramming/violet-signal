fn main() {
    let directory = "../libsignal/rust/message-backup/src/proto";
    let schema = format!("{directory}/backup.proto");
    println!("cargo:rerun-if-changed={schema}");
    prost_build::Config::new()
        .boxed(".signal.backup.Frame.item.chatItem")
        .boxed(".signal.backup.DirectStoryReplyMessage.reply.textReply")
        .boxed(".signal.backup.ChatStyle.wallpaper.wallpaperPhoto")
        .compile_protos(&[schema], &[directory])
        .expect("compile official Signal backup schema");
}
