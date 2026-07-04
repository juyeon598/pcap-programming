#include <stdlib.h>
#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
{
  struct ethheader *eth = (struct ethheader *)packet;
  // packet 시작 = Ethernet Header 시작이므로 그대로 캐스팅

  /* ---------- 1. Ethernet Header ---------- */
  if (ntohs(eth->ether_type) != 0x0800) {
    // ether_type이 0x0800이 아니면 IP 패킷이 아님 (ARP 등) -> 무시
    // ntohs(): 네트워크 바이트 순서 (Big Endian)을 호스트 순서로 변환

    return;
  }

  printf("=====================================================\n");
  printf("[Ethernet Header]\n");
  // MAC 주소: 6바이트를 하나씩 읽어 '%02x:' 형식으로 출력
  printf("   Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
         eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
         eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
  printf("   Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
         eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
         eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

  /* ---------- 2. IP Header ---------- */
  struct ipheader *ip = (struct ipheader *)
                        (packet + sizeof(struct ethheader));
  // Ethernet 14바이트를 지나면 IP Header 시작

  // IP 헤더 길이는 고정이 아니라 iph_ihl(4비트, 4바이트 단위) 값으로 계산해야 함
  int ip_header_len = ip->iph_ihl * 4;
  // iph_ihl: IP Header 길이를 4바이트 단위로 나타낸 4비트 필드
  // ex. iph_ihl = 5 -> 5 x 4 = 20바이트 (Options 없는 기본 헤더)
  //     iph_ihl = 6 -> 6 x 4 = 24바이트 (Options 포함)
  // sizeof(struct ipheader)를 그냥 쓰면 Options가 있을 때 위치가 틀어짐

  printf("[IP Header] (header length = %d bytes)\n", ip_header_len);
  printf("   Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
  printf("   Dst IP: %s\n", inet_ntoa(ip->iph_destip));
  // inet_ntoa(): struct in_addr -> '192.168.x.x' 형식 문자열로 변환

  /* ---------- TCP만 처리, UDP는 무시 ---------- */
  if (ip->iph_protocol != IPPROTO_TCP) {
  // TCP(프로토콜 번호 6)가 아니면 UDP 등 -> 무시
    printf("   (TCP가 아니므로 무시함)\n");
    return;
  }

  /* ---------- 3. TCP Header ---------- */
  // IP 헤더가 끝나는 지점(가변 길이!)부터 TCP 헤더가 시작됨
  struct tcpheader *tcp = (struct tcpheader *)
                          (packet + sizeof(struct ethheader) + ip_header_len);
  // IP Header가 끝나는 지점부터 TCP Header 시작
  // ip_header_len을 빠뜨리면 TCP Header를 잘못된 위치에서 읽게 됨

  // TCP 헤더 길이도 고정이 아니라 TH_OFF 매크로(Data Offset 필드)로 계산해야 함 
  int tcp_header_len = TH_OFF(tcp) * 4;
  // TH_OFF 매크로: (tcp_offx2 & 0xf0) >> 4
  //    0xf0 = 11110000 -> 상위 4비트만 남기기
  //    >> 4            -> 4바이트 단위 값을 바이트 단위로 변환
  // ex. tcp_offx2 = 0x80 -> (0x80 & 0xf0)>>4 = 8 -> 8 x 4 = 32바이트

  printf("[TCP Header] (header length = %d bytes)\n", tcp_header_len);
  printf("   Src Port: %d\n", ntohs(tcp->tcp_sport));
  printf("   Dst Port: %d\n", ntohs(tcp->tcp_dport));
  // 포트 번호도 네트워크 바이트 순서이므로 ntohs() 변환 필요

  /* ---------- 4. HTTP Message (Application Layer Payload) ---------- */
  // Ethernet + IP + TCP 헤더를 모두 지난 지점이 바로 Payload(HTTP 메시지 등) 시작점
  int header_total_len = sizeof(struct ethheader) + ip_header_len + tcp_header_len;

  // IP 전체 길이(ntohs(ip->iph_len))에서 IP/TCP 헤더 길이를 빼면 순수 데이터(payload) 길이
  int payload_len = ntohs(ip->iph_len) - ip_header_len - tcp_header_len;
  // iph_len: IP 전체 패킷 길이 (IP Header + TCP Header + Payload)
  // 여기서 헤더 두 개를 빼면 순수 데이터 길이만 남음

  if (payload_len > 0) {
    const u_char *payload = packet + header_total_len;

    printf("[HTTP Message] (payload length = %d bytes)\n", payload_len);
    // 출력 가능한 문자만 보이도록 한 글자씩 출력 (이진 데이터 깨짐 방지)
    for (int i = 0; i < payload_len; i++) {
      printf("%c", payload[i]); //  바이트를 문자로 그대로 출력
    }
    printf("\n");
  } else {
    printf("[HTTP Message] (payload 없음 - ACK 패킷 등)\n");
    // payload_len = 0: 데이터 없이 ACK만 있는 패킷
  }
}

int main()
{
  pcap_t *handle;
  char errbuf[PCAP_ERRBUF_SIZE];
  struct bpf_program fp;
  char filter_exp[] = "tcp port 80";   
  // TCP 패킷만 캡처 (UDP는 BPF 필터 단계에서부터 제외)
  // 평문 HTTP만 보기 위해 port 80으로 좁힘
  bpf_u_int32 net;

  // Step 1: Open live pcap session on NIC
  handle = pcap_open_live("en0", BUFSIZ, 1, 1000, errbuf);
  // "en0": macOS Wi-Fi 인터페이스
  // BUFSIZ: 캡처 버퍼 크기
  // 1: Promiscuous Mode (다른 호스트 패킷도 캡처 가능)
  // 1000: 타임아웃 (ms)

  if (handle == NULL) {
    fprintf(stderr, "Couldn't open device: %s\n", errbuf);
    exit(EXIT_FAILURE);
  }

  // Step 2: Compile filter_exp into BPF pseudo-code
  if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
    pcap_perror(handle, "Error compiling filter:");
    exit(EXIT_FAILURE);
  }
  if (pcap_setfilter(handle, &fp) != 0) {
    pcap_perror(handle, "Error setting filter:");
    exit(EXIT_FAILURE);
  }

  // Step 3: Capture packets
  pcap_loop(handle, -1, got_packet, NULL);

  pcap_close(handle);
  return 0;
}