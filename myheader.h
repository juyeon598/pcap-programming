#include <sys/types.h> // u_char, u_short, u_int 등 타입 정의용
#include <netinet/in.h> // struct in_addr (IP 주소 저장 구조체) 정의용

/* Ethernet header */
struct ethheader {
    u_char  ether_dhost[6];    // 목적지 MAC 주소 (6바이트)
    u_char  ether_shost[6];    // 출발지 MAC 주소 (6바이트)
    u_short ether_type;        // 상위 프로토콜 종류 -> 0x0800 = IPv4 0x0806 = ARP
};                             // 합계: 고정 14바이트

/* IP Header */
struct ipheader {
  unsigned char      iph_ihl:4, // IP Header 길이 (4비트, 4바이트 단위) -> 실제 길이 = iph_ihl * 4
                     iph_ver:4; // IP 버전 (4: IPv4)
  unsigned char      iph_tos; //Type of service
  unsigned short int iph_len; // IP 패킷 전체 길이 (Header + Data)
  unsigned short int iph_ident; // 단편화 식별자
  unsigned short int iph_flag:3, // 단편화 플래그
                     iph_offset:13; // 단편화 오프셋
  unsigned char      iph_ttl; // Time to Live (홉 수 제한)
  unsigned char      iph_protocol; // 상위 프로토콜 (6=TCP, 17=UDP, 1=ICMP)
  unsigned short int iph_chksum; // 헤더 체크섬
  struct  in_addr    iph_sourceip; // 출발지 IP 주소
  struct  in_addr    iph_destip;   // 목적지 IP 주소
};

/* ICMP Header  */
struct icmpheader {
  unsigned char icmp_type; // ICMP 메시지 타입 (8=요청, 0=응답)
  unsigned char icmp_code; // 세부 코드
  unsigned short int icmp_chksum; // 체크섬
  unsigned short int icmp_id;     // 식별자
  unsigned short int icmp_seq;    // 시퀀스 번호
};

/* UDP Header */
struct udpheader
{
  u_int16_t udp_sport;           // 출발지 포트
  u_int16_t udp_dport;           // 목적지 포트
  u_int16_t udp_ulen;            // UDP 전체 길이 (Header + Data)
  u_int16_t udp_sum;             // 체크섬
};

/* TCP Header */
struct tcpheader {
    u_short tcp_sport;               // 출발지 포트 번호 (2바이트)
    u_short tcp_dport;               // 목적지 포트 번호 (2바이트)
    u_int   tcp_seq;                 // 시퀀스 번호 (4바이트)
    u_int   tcp_ack;                 // ACK 번호 (4바이트)
    u_char  tcp_offx2;               // 상위 4비트: Data Offset (헤더 길이)
                                     // 하위 4비트: 예약
#define TH_OFF(th)      (((th)->tcp_offx2 & 0xf0) >> 4)
// 0xf0 = 1111 0000 -> 비트 AND로 상위 4비트만 남김
// >> 4             -> 오른쪽으로 4칸 시프트해 실제 숫자를 꺼냄
// ex. tcp_offx2 = 0x80 -> (0x80 & 0xf0) >> 4 = 8 → 8×4 = 32바이트
    u_char  tcp_flags; // 제어 플래그 (1바이트, 각 비트가 하나의 플래그)
#define TH_FIN  0x01 // 연결 종료 요청
#define TH_SYN  0x02 // 연결 수립 요청 (3-way handshake 시작)
#define TH_RST  0x04 // 연결 강제 종료
#define TH_PUSH 0x08 // 수신 버퍼에 쌓지 않고 바로 전달 요청
#define TH_ACK  0x10 // 수신 확인 응답
#define TH_URG  0x20 // 긴급 데이터 포함
#define TH_ECE  0x40 // 혼잡 알림 (ECN)
#define TH_CWR  0x80 // 혼잡 윈도우 축소
#define TH_FLAGS        (TH_FIN|TH_SYN|TH_RST|TH_ACK|TH_URG|TH_ECE|TH_CWR)
    u_short tcp_win;                 // 수신 윈도우 크기
    u_short tcp_sum;                 // 체크섬
    u_short tcp_urp;                 // 긴급 포인터
};

/* Psuedo TCP header */
struct pseudo_tcp
{
        unsigned saddr, daddr; // 출발지/목적지 IP 주소 (체크섬 계산용)
        unsigned char mbz; // 예약 필드 (0으로 채움)
        unsigned char ptcl; // 프로토콜 번호 (TCP = 6)
        unsigned short tcpl; // TCP 헤더 + 데이터 전체 길이
        struct tcpheader tcp; // TCP 헤더
        char payload[1500]; // 데이터 (최대 1500바이트)
};