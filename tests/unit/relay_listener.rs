//! 回环 TCP 验证网关监听器逐连接设置低延迟选项，并保留对端地址。
//! @author kongweiguang

use axum::serve::Listener;
use tokio::net::{TcpListener, TcpStream};

/// 网关的入站连接在升级前就应关闭 Nagle，避免短控制帧等待前一个数据段确认。
#[tokio::test]
async fn gateway_enables_nodelay_on_each_accepted_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut gateway = super::gateway_listener(listener);
    for _ in 0..2 {
        let (client, (accepted, peer)) =
            tokio::join!(TcpStream::connect(addr), Listener::accept(&mut gateway));
        let client = client.unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(accepted.nodelay().unwrap(), "网关入站仍在合并小包");
    }
}
