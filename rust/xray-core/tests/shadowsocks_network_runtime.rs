use base64::{Engine, engine::general_purpose::STANDARD};
use rand::rngs::OsRng;
use serde_json::json;
use tokio::{
    net::{TcpStream, UdpSocket},
    time::{Duration, timeout},
};
use xray_core::{
    Config, Server,
    address::Destination,
    protocol::shadowsocks::CipherKind,
    protocol::shadowsocks_udp::{Cipher2022, Client2022, LegacyCipher, Method2022},
};

#[tokio::test]
async fn udp_only_shadowsocks_reports_ephemeral_udp_address_and_never_binds_tcp() {
    timeout(Duration::from_secs(10),async {
        let echo=UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target=Destination::from(echo.local_addr().unwrap());
        let task=tokio::spawn(async move {
            let mut buffer=[0;1024];
            loop {
                let (size,peer)=echo.recv_from(&mut buffer).await.unwrap();
                for byte in &mut buffer[..size] {*byte^=0xa5;}
                echo.send_to(&buffer[..size],peer).await.unwrap();
            }
        });
        for (method,modern) in [("aes-128-gcm",None),("2022-blake3-aes-128-gcm",Some(Method2022::Aes128Gcm)),("2022-blake3-chacha20-poly1305",Some(Method2022::ChaCha20Poly1305))] {
            let password=modern.map_or_else(||"password".into(),|kind|STANDARD.encode(vec![7;kind.key_len()]));
            let config=Config::from_json(&json!({"inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"shadowsocks","settings":{"method":method,"password":password,"network":["UDP"]}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"],"port":target.port}]}}]}).to_string()).unwrap();
            let server=Server::start(config).await.unwrap();
            assert_eq!(server.local_addresses().len(),1);
            let address=server.local_addresses()[0];
            assert_ne!(address.port(),0);
            assert!(TcpStream::connect(address).await.is_err(),"UDP-only {method} bound TCP");
            let socket=UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let mut client=modern.map(|kind|Client2022::new(Cipher2022::from_password(kind,&password).unwrap(),&mut OsRng));
            let legacy=LegacyCipher::from_password(CipherKind::Aes128Gcm,password.as_bytes());
            let payload=b"UDP-only ephemeral listener";
            let packet=if let Some(client)=&mut client {client.encode(&target,payload,now,&mut OsRng).unwrap()} else {legacy.seal_with_salt(&target,payload,&[7;16]).unwrap()};
            socket.send_to(&packet,address).await.unwrap();
            let mut response=[0;2048];
            let (size,from)=timeout(Duration::from_secs(2),socket.recv_from(&mut response)).await.unwrap().unwrap();
            assert_eq!(from,address);
            let reply=if let Some(client)=&mut client {client.decode(&response[..size],now).unwrap().datagram} else {legacy.open(&response[..size]).unwrap()};
            assert_eq!(reply.destination,target);
            assert!(reply.payload.iter().zip(payload).all(|(received,sent)|*received==*sent^0xa5));
            server.shutdown().await.unwrap();
            let _released=UdpSocket::bind(address).await.expect("shutdown releases UDP-only socket");
        }
        task.abort();
    }).await.unwrap();
}
