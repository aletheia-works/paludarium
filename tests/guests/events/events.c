/* Events finite raw Linux ABI observations; no libc/runtime startup. */
typedef unsigned long U;
typedef long I;
static I sc(I n,U a,U b,U c,U d,U e,U f) {
 register U r10 __asm__("r10")=d, r8 __asm__("r8")=e, r9 __asm__("r9")=f;
 I r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;
}
#define S(n,a,b,c) sc(n,(U)(a),(U)(b),(U)(c),0,0,0)
#define NB 0x800
#define CE 0x80000
#define ET 0x80000000U
#define ONE 0x40000000U
struct Ev { unsigned events; U data; } __attribute__((packed));
struct Poll { int fd; short events,revents; };
static volatile I signals;
static void handler(int sig) {(void)sig;signals++;}
__asm__(".global restorer\nrestorer: mov $15,%rax; syscall");
extern void restorer(void);
static void action(U h,U flags) {U a[4]={h,flags|0x4000000,(U)restorer,0};sc(13,14,(U)a,0,8,0,0);}
static void alarm_us(U us) {U a[4]={0,0,0,us};S(38,0,a,0);}
static U now(void) {U t[2];S(228,1,t,0);return t[0]*1000000000+t[1];}
static I event(U value,U flags){return S(290,value,flags,0);}
static I ep(void){return S(291,0,0,0);}
static I ctl(I e,I op,I fd,unsigned mask,U data) {struct Ev ev={mask,data};return sc(233,e,op,fd,(U)&ev,0,0);}
static I wait(I e,struct Ev *out,I max,I ms){return sc(232,e,(U)out,max,ms,0,0);}
static I put(I fd,U value){return S(1,fd,&value,8);}
static I get(I fd,U *value){return S(0,fd,value,8);}
static void closefd(I fd){S(3,fd,0,0);}
static char pressure_buffer[65536],pressure_stack[65536] __attribute__((aligned(16)));
static int pressure_fds[2];
static unsigned pressure_ready,pressure_tid;
static U pressure_drained;
extern I pressure_spawn(U flags,void *sp,unsigned *ptid,unsigned *ctid,void *tls);
void pressure_child(void) {
 while(!__atomic_load_n(&pressure_ready,__ATOMIC_SEQ_CST)){}
 for(unsigned i=0;i<2048;i++){I r=S(0,pressure_fds[1],pressure_buffer,sizeof(pressure_buffer));if(r<0)break;__atomic_fetch_add(&pressure_drained,(U)r,__ATOMIC_SEQ_CST);}
 S(60,0,0,0);__builtin_unreachable();
}
__asm__(".global pressure_spawn\npressure_spawn: mov %rcx,%r10; mov $56,%eax; syscall; test %rax,%rax; jnz 1f; xor %ebp,%ebp; call pressure_child; ud2; 1: ret");
static I fill_stream(int fd,I *partial,U *queued) {
 I last=0;*partial=0;*queued=0;
 for(unsigned i=0;i<1024;i++) {last=S(1,fd,pressure_buffer,sizeof(pressure_buffer));if(last<0)break;*queued+=(U)last;if((U)last<sizeof(pressure_buffer))*partial=1;}
 return last;
}
/* 101 to 104 look at what puts a file on the ready list, and write each wait
   as two bytes: how many events came, whether the eventfd's came first, and
   what the file's gave, a bit for each event. */
struct Src{int f,o;};
static void nap(U us){U t[2]={0,us*1000};S(35,t,0,0);}
static unsigned short seen(I e,I max){static const unsigned bits[8]={1,2,4,8,0x10,0x40,0x100,0x2000};
 struct Ev got[4]={{0,0}};I n=wait(e,got,max,0);unsigned v=0,r=n<0?7:(unsigned)n;
 for(I at=0;at<n;at++)if(got[at].data==1)v=got[at].events;
 if(n>0&&got[0].data==2)r|=8;
 for(int b=0;b<8;b++)if(v&bits[b])r|=16u<<b;
 if(v&~0x215fu)r|=0x8000;
 return (unsigned short)r;}
static void loopback(int *q,int type){unsigned a[4]={2,0x0100007f,0,0},n[4]={2,0x0100007f,0,0};int len=16;I l=S(41,2,type|NB,0);
 S(49,l,a,16);S(51,l,a,&len);if(type==1)S(50,l,4,0);
 q[1]=S(41,2,type,0);if(type==2)S(49,q[1],n,16);S(42,q[1],a,16);
 if(type==1){S(72,q[1],4,NB);struct Poll w={(int)l,1,0};S(7,&w,1,1000);q[0]=sc(288,l,0,0,NB,0,0);closefd(l);}
 else{len=16;S(51,q[1],n,&len);S(42,l,n,16);q[0]=l;S(72,q[1],4,NB);}}
static void terminal(int *q){int num=0,zero=0,i=9;char path[16]="/dev/pts/";
 q[0]=sc(257,-100,(U)"/dev/ptmx",2|0x100|NB,0,0,0);S(16,q[0],0x40045431,&zero);S(16,q[0],0x80045430,&num);
 if(num>=100)path[i++]='0'+num/100;
 if(num>=10)path[i++]='0'+num/10%10;
 path[i++]='0'+num%10;path[i]=0;q[1]=sc(257,-100,(U)path,2|0x100|NB,0,0,0);}
static int held(I fd){int n=0;S(16,fd,0x541b,&n);return n;}
/* Ends the case, and tells the line of the wait that did. */
static void gave_up(int line){char text[]="line 000: what it waits for did not come\n";
 for(int i=7;i>4;i--){text[i]='0'+line%10;line/=10;}
 S(1,2,text,sizeof text-1);S(231,1,0,0);}
/* Waits until a side of a terminal holds `n` bytes in all: a thread of the
   kernel's own hands them over, however late, and wakes who waits before
   `FIONREAD` can count them. If they did not come after 10,000 naps, the case
   fails, before the harness stops it. */
static void waits(I to,int n,int line){for(int i=0;held(to)<n;i++){if(i==10000)gave_up(line);nap(1000);}}
#define comes(to,n) waits(to,n,__LINE__)
/* Writes to one side of a terminal and waits until the other has it all. */
static void typed(I from,I to,const char *b,I n,int line){int had=held(to);S(1,from,b,n);waits(to,had+n,line);}
#define types(from,to,b,n) typed(from,to,b,n,__LINE__)
static void toggle(I fd,int word,unsigned bit){unsigned t[16]={0};S(16,fd,0x5401,t);t[word]^=bit;S(16,fd,0x5402,t);nap(2000);}
static void expire(I fd){U t[4]={0,0,0,1};sc(286,fd,0,(U)t,0,0,0);nap(1000);}
static struct Src source(int k){int q[2]={-1,-1},on=1;struct Src s;
 if(k==0)q[0]=q[1]=event(0,NB);
 if(k==1||k==2)S(293,q,NB,0);
 if(k>=3&&k<=5){sc(53,1,(k==3?1:k==4?5:2)|NB,0,(U)q,0,0);S(1,q[0],"b",1);}
 if(k==6)q[0]=S(283,1,NB,0);
 if(k==7||k==8)loopback(q,k==7?2:1);
 if(k>=9)terminal(q);
 if(k==10)S(16,q[0],0x5420,&on);
 s.f=q[k==2||k==9];s.o=q[!(k==2||k==9)];
 if(k==2)while(S(1,s.f,pressure_buffer,4096)>0){}
 return s;}
/* What wakes it for input, or for output; of a terminal's master, for a
   control packet, which `EPOLLPRI` tells of. */
static void moves(struct Src s,int k,int out){char b[8]="b\n";
 if(k==0){if(out)get(s.f,(U*)b);else put(s.f,1);return;}
 if(k==6){if(out)get(s.f,(U*)b);else expire(s.f);return;}
 if(k==10){if(out)toggle(s.o,0,0x400);else types(s.o,s.f,"b",1);return;}
 if(!out&&k==9){int had=held(s.o);types(s.o,s.f,b,2);comes(s.o,had+3);return;} /* its echo too */
 if(!out){S(1,k==2?s.f:s.o,b,1);return;}
 if(k==1||k==8)S(0,s.f,b,1);
 if(k==2)S(0,s.o,pressure_buffer,4096);
 if(k>=3&&k<=5)S(0,s.o,b,1);
 if(k==7)S(1,s.f,b,1);
 if(k==9){types(s.f,s.o,b,1);S(0,s.o,pressure_buffer,64);nap(2000);}}
static void table(int from,int to){static const unsigned events[7]={1,4,5,2,0x2000,0x40,0x100},modes[3]={0,ET,ONE};
 for(int k=from;k<to;k++)for(int v=0;v<7;v++)for(int m=0;m<3;m++)for(int max=1;max<5;max+=3)for(int n=0;n<5;n++){
  /* `docs/guide/limitations.md`: `EPOLLRDNORM` and `EPOLLWRNORM` of a pipe
     or a socket. */
  if((v==5&&(0x1ba>>k&1))||(v==6&&(0x1be>>k&1)))continue;
  unsigned short r[4];struct Src s=source(k);I g=event(0,NB),e=ep();
  ctl(e,1,s.f,events[v]|modes[m],1);ctl(e,1,g,1|ET,2);r[0]=seen(e,4);
  if(m==2)ctl(e,3,s.f,events[v]|ONE,1);
  if(n<3){if(n!=1)moves(s,k,0);else moves(s,k,1);put(g,1);if(n==2)moves(s,k,1);r[1]=seen(e,max);}
  else{put(g,1);moves(s,k,n==4);r[1]=seen(e,max);put(g,1);moves(s,k,n==3);}
  r[2]=seen(e,max);r[3]=seen(e,4);S(1,1,r,8);
  closefd(e);closefd(g);closefd(s.f);if(s.o!=s.f&&s.o>=0)closefd(s.o);}}
/* 105: what an epoll tells of a pipe's writer whose last reader closes, and of
   a TCP connection that ends, for each mask, level- and edge-triggered; then
   where a timer that expired before it was added is listed. */
static void ends(void){static unsigned short all[73][4];static const unsigned pm[4]={4,1,5,0},tm[6]={1,4,0x2000,0x10,0,0x2015};int n=0;
 for(int fill=0;fill<3;fill++)for(int m=0;m<4;m++)for(int t=0;t<2;t++,n++){int q[2];S(293,q,NB,0);
  if(fill)S(1,q[1],pressure_buffer,fill==1?4096:65536);
  I e=ep();ctl(e,1,q[1],pm[m]|(t?ET:0),1);all[n][0]=seen(e,4);closefd(q[0]);
  all[n][1]=seen(e,4);all[n][2]=seen(e,4);
  struct Poll w={q[1],4,0};S(7,&w,1,0);all[n][3]=(unsigned short)w.revents;closefd(q[1]);closefd(e);}
 for(int k=0;k<4;k++)for(int m=0;m<6;m++)for(int t=0;t<2;t++,n++){int q[2]={-1,-1},reset[2]={1,0};
  unsigned gone[4]={2|(1u<<24),0x0100007f,0,0};
  if(k==0)q[0]=S(41,2,1|NB,0);else loopback(q,1);
  if(k==2)S(1,q[0],"b",1);
  if(k==1)sc(54,q[1],1,13,(U)reset,8,0);
  nap(1000);
  I e=ep();ctl(e,1,q[0],tm[m]|(t?ET:0),1);all[n][0]=seen(e,4);
  if(k==0)S(42,q[0],gone,16);else closefd(q[1]);
  struct Poll w={q[0],0x2000,0};S(7,&w,1,5000);nap(1000); /* until it ended, however late */
  all[n][1]=seen(e,4);all[n][2]=seen(e,4);all[n][3]=seen(e,4);closefd(q[0]);closefd(e);}
 I e=ep(),b=event(0,NB),c=S(283,1,NB,0);ctl(e,1,b,1|ET,2);expire(c);put(b,1);ctl(e,1,c,1|ET,1);all[n][0]=seen(e,4);
 S(1,1,all,sizeof(all));}
/* The two epolls of each row wait edge-triggered, for input and for output,
   and saw the file as it was before; then as it is, twice each. Two
   rows wait for `EPOLLPRI` for input, as output stops and is flushed; in the
   last three a stream shuts down itself, `EPOLLRDHUP` for input too. */
/* Two signal files on one epoll, A with one signal's mask and B maybe, and a
   signal sent; then one's mask is set to the same, to more, to another or to
   none, and two waits. Level- and edge-triggered, with a wait before it or not. */
static void masks(void){U u1=1UL<<9,u2=1UL<<11,sets[4]={u1,u1|u2,u2,0},both=u1|u2;static unsigned short all[64][3];U none[2]={0,0};
 sc(14,0,(U)&both,0,8,0,0);
 for(int n=0;n<64;n++){I e=ep(),q[2];for(int i=0;i<2;i++)q[i]=sc(289,-1,(U)&u1,8,NB,0,0);
  ctl(e,1,q[0],1|(n&8?ET:0),1);if(n&16)ctl(e,1,q[1],1|(n&8?ET:0),2);
  S(62,S(39,0,0,0),10,0);if(n&4)all[n][0]=seen(e,4);
  sc(289,q[n>>5],(U)&sets[n&3],8,0,0,0);
  all[n][1]=seen(e,4);all[n][2]=seen(e,4);
  sc(128,(U)&both,0,(U)none,8,0,0);closefd(q[0]);closefd(q[1]);closefd(e);}
 S(1,1,all,sizeof(all));}
static void wakes(void){for(int n=0;n<29;n++){int q[2]={-1,-1},on=1,how=n%3;unsigned addr[4]={2,0x0100007f,0,0};I a;unsigned short r[4];
  if(n<9){q[0]=S(41,2,(n<3?2:1)|NB,0);if(n<3||n>5)S(49,q[0],addr,16);if(n>5)S(50,q[0],4,0);}
  else if(n<18||n>25)sc(53,1,(n<12||n>25?1:n<15?5:2)|NB,0,(U)q,0,0);
  else if(n!=23){terminal(q);if(n>21)S(16,q[0],0x5420,&on);}
  else{q[0]=S(283,1,NB,0);expire(q[0]);}
  a=n==18||n==19||n==21?q[1]:q[0];
  I e=ep(),d=ep();ctl(e,1,a,(n>25?0x2001:n>23?2:1)|ET,1);ctl(d,1,a,4|ET,1);if(n!=23){seen(e,4);seen(d,4);}
  if(n<9||n>25)S(48,a,n>25?n-26:how,0);
  else if(n<18)S(48,q[1],how,0);
  else if(n==18||n==20)toggle(q[1],3,8);
  else if(n==19)toggle(q[1],3,0);
  else if(n==21)toggle(q[0],3,8);
  else if(n==22)toggle(q[1],0,0x400);
  else if(n==23)expire(q[0]);
  else S(16,q[1],n==24?0x540a:0x540b,n==24?0:1);
  r[0]=seen(e,4);r[1]=seen(d,4);r[2]=seen(e,4);r[3]=seen(d,4);S(1,1,r,8);
  closefd(e);closefd(d);closefd(q[0]);if(q[1]>=0)closefd(q[1]);}}
/* What each call on a side of a terminal wakes: the master for input or a
   control packet, for output and for `EPOLLWRNORM`, and the slave for the same
   three, each edge-triggered and seen before. Each call on either side, with packet mode
   and without, and with bytes waiting both ways and without. What a call sends
   the other side is waited for by its count: a line of two bytes is one of
   three to the master, whose own comes back as an echo too. */
static void calls(int from,int to){for(int c=from;c<to;c++)for(int n=0;n<8;n++){int q[2],on=1,off=0;I e[6];char b[4]="b\n";
  unsigned t[16]={0};unsigned short r[6];unsigned short size[4]={30,90,0,0};terminal(q);
  I f=q[n&1];if(n&2)S(16,q[0],0x5420,&on);
  if(n&4){S(1,q[0],b,2);S(1,q[1],b,2);comes(q[1],2);comes(q[0],6);}
  if(c==9)S(16,f,0x540a,0);
  nap(2000);
  for(int way=0;way<6;way++){e[way]=ep();ctl(e[way],1,q[way/3],(way%3==0?3:way%3==1?4:0x100)|ET,1);seen(e[way],4);}
  S(16,f,0x5401,t);int had[2]={held(q[0]),held(q[1])};
  if(c<3)S(16,f,0x540b,c);              /* TCFLSH */
  else if(c==3)S(16,q[0],0x5420,n&2?&off:&on); /* TIOCPKT */
  else if(c==4)S(16,f,0x5414,size);     /* TIOCSWINSZ */
  else if(c<8){if(c==7)t[3]^=8;S(16,f,c==5?0x5403:0x5404,t);} /* TCSETSW, TCSETSF */
  else if(c<12)S(16,f,0x540a,c-8);      /* TCXONC */
  else if(c==12)S(1,f,b,2);
  else if(c==13)S(0,f,b,4);
  else S(16,f,0x5412,b);                /* TIOCSTI */
  if(c==12){comes(q[0],had[0]+3);if(f==q[0])comes(q[1],had[1]+2);}
  if((c==10||c==11)&&f==q[1])comes(q[0],had[0]+1); /* a stop or start character */
  if(c==10&&n&2&&f==q[0])for(int i=0;;i++){ /* the slave's, told in a packet; looked for, as it ends no wait for `POLLPRI` alone */
   struct Poll stopped={q[0],2,0};if(S(7,&stopped,1,0))break;if(i==10000)gave_up(__LINE__);nap(1000);}
  nap(2000);
  for(int way=0;way<6;way++)r[way]=seen(e[way],4);
  S(1,1,r,12);
  for(int way=0;way<6;way++)closefd(e[way]);
  closefd(q[1]);closefd(q[0]);}}
/* What a datagram sent over UDP wakes of its sender, which waits
   edge-triggered for output and was seen before: each way to send one, or to
   fail to, twice looked at, with how many bytes went. The second epoll waits
   for the sender's output and the receiver's input, whose order it gives. */
static void sends(void){for(int n=0;n<9;n++){int q[2],on=1;unsigned no[4]={2,0x0100007f,0,0},own[4]={0};int len=16;long r[8];
  loopback(q,2);I s=q[1],e=ep(),d=ep(),x=S(41,2,2|NB,0);S(49,x,no,16);S(51,x,no,&len);closefd(x); /* a port nobody has */
  if(n==5){len=16;S(51,s,own,&len);S(42,s,own,16);}
  ctl(e,1,s,4|ET,1);ctl(d,1,q[0],1|ET,1);ctl(d,1,s,4|ET,2);seen(e,4);seen(d,4);
  if(n==1)r[0]=sc(44,s,(U)"",0,0,0,0);
  else if(n==2||n==3||n==8)r[0]=sc(44,s,(U)"abc",3,0x8000,0,0); /* MSG_MORE */
  else if(n==4)r[0]=sc(44,s,(U)"abc",3,0,(U)no,16);
  else if(n==6)r[0]=sc(44,s,(U)pressure_buffer,65508,0,0,0); /* EMSGSIZE */
  else if(n==7){S(48,s,1,0);seen(e,4);seen(d,4);r[0]=sc(44,s,(U)"abc",3,0x4000,0,0);}
  else r[0]=sc(44,s,(U)"abc",3,0,0,0);
  r[1]=seen(e,4);r[2]=seen(d,4);
  if(n==3)r[3]=sc(44,s,(U)"d",1,0,0,0);
  else if(n==8)r[3]=sc(44,s,(U)pressure_buffer,65508,0x8000,0,0);
  else if(n==2)r[3]=sc(54,s,17,1,(U)&on,4,0)|sc(54,s,17,1,(U)&(int){0},4,0); /* UDP_CORK, on and off */
  else r[3]=0;
  r[4]=seen(e,4);r[5]=seen(d,4);r[6]=sc(45,s,(U)pressure_buffer,8,0,0,0);r[7]=seen(e,4);
  S(1,1,r,64);closefd(e);closefd(d);closefd(q[0]);closefd(s);}}
static long bits(I fd){struct Poll p={(int)fd,0x203f,0};S(7,&p,1,0);return p.revents;}
/* A TCP socket that is shut down with no connection: never connected, refused,
   connected and closed at both ends, each way, then twice, listening, and
   refused and disconnected; what it shows, what a read and a write of it
   give (the write first in the last rows), the same once it connects and its peer wrote, and how it connects
   again. Not how one that listened connects: that depends on the kernel. */
static void unconnected(void){for(int n=0;n<24;n++){int how=n%3,kind=n/3,q[2],len=16,error=0;long r[18]={0};
  unsigned a[4]={2,0x0100007f,0,0};I l=S(41,2,1|NB,0),s=S(41,2,1|NB,0),e=ep(),d=ep();S(49,l,a,16);S(51,l,a,&len);
  struct Poll w={(int)s,4,0};
  if(kind==1||kind>5){S(42,s,a,16);S(7,&w,1,1000);}
  if(kind>5){unsigned none[4]={0};S(42,s,none,16);}
  if(kind==4){S(42,s,a,16);S(7,&w,1,1000);len=4;sc(55,s,1,4,(U)&error,(U)&len,0);}
  if(kind==5)S(50,s,4,0);
  S(50,l,4,0);
  if(kind==2){loopback(q,1);closefd(s);s=q[1];S(48,s,1,0);closefd(q[0]);nap(2000);S(0,s,pressure_buffer,8);}
  ctl(e,1,s,1|ET,1);ctl(d,1,s,4|ET,1);seen(e,4);seen(d,4);
  r[0]=S(48,s,how,0);r[1]=seen(e,4);r[2]=seen(d,4);r[3]=bits(s);
  if(kind==3){r[0]=S(48,s,(how+1)%3,0);r[1]=seen(e,4);r[2]=seen(d,4);r[3]=bits(s);}
  if(kind==7)r[5]=sc(44,s,(U)"abc",3,0x4000,0,0);
  r[4]=S(0,s,pressure_buffer,8);if(kind!=7)r[5]=sc(44,s,(U)"abc",3,0x4000,0,0);
  if(kind==5)goto shown;
  r[6]=S(42,s,a,16);if(r[6]==-115){w.fd=(int)s;S(7,&w,1,1000);r[7]=S(42,s,a,16);}
  r[8]=bits(s);r[9]=S(0,s,pressure_buffer,8);r[10]=sc(44,s,(U)"abc",3,0x4000,0,0);
  w.fd=(int)l;w.events=1;S(7,&w,1,0);I c=sc(288,l,0,0,NB,0,0);
  if(c>=0){nap(1000);r[11]=bits(c);r[12]=S(1,c,"xy",2);nap(1000);r[13]=S(0,s,pressure_buffer,8);closefd(c);}
  else r[11]=c;
  /* Again, then disconnected (AF_UNSPEC), and again. */
  r[14]=S(42,s,a,16);{unsigned none[4]={0};r[15]=S(42,s,none,16);}
  r[16]=bits(s);r[17]=S(42,s,a,16);
  shown:S(1,1,r,144);closefd(e);closefd(d);closefd(s);closefd(l);}}
static I run(I *o) {
 if(CASE==104){calls(0,14);return 0;}
 if(CASE==106){sends();return 0;}
 if(CASE==107){unconnected();return 0;}
 if(CASE==108){masks();return 0;}
 if(CASE==1000){calls(14,15);return 0;} /* as root; not built */
 if(CASE==101){table(0,7);return 0;}
 if(CASE==102){table(7,11);return 0;}
 if(CASE==103){wakes();return 0;}
 if(CASE==105){ends();return 0;}
 U x=0;struct Ev out[4]={{0,0}};I fd=-1,e=-1,d=-1;int p[2]={-1,-1};char b[8]={0};int id=CASE;
 /* 84 and 85 write 128 KiB to a pipe at once; a child holding its only
    read end waits until 64 KiB fill it, which the parent is still inside
    the write for, and exits. The write gives the 64 KiB with SIGPIPE, which
    84 blocks (pending right after it; a next write is EPIPE) and 85
    leaves to kill the process before it writes again. 86 writes with
    pwritev2's RWF_NOSIGNAL, which spares SIGPIPE after the part and with
    the next write's EPIPE (none pending after both). */
 if(CASE>=84&&CASE<=86) {
  U blocked=1UL<<12,pending=0;int queued=0;I pid,status=0;
  char *big=(char *)sc(9,0,131072,3,0x22,(U)-1,0);
  struct{char *base;U len;}iov={big,131072};
  if(CASE!=85)sc(14,0,(U)&blocked,0,8,0,0);
  if(sc(293,(U)p,0,0,0,0,0)!=0)return 1;
  pid=S(57,0,0,0);
  if(pid==0){
   closefd(p[1]);
   while(S(16,p[0],0x541B,&queued)==0&&queued<65536)S(24,0,0,0);
   S(60,0,0,0);__builtin_unreachable();
  }
  closefd(p[0]);
  if(CASE==86){
   o[0]=sc(328,p[1],(U)&iov,1,(U)-1,0,0x100);iov.len=1;
   if(o[0]<0)S(62,pid,9,0); /* no pwritev2: the reader would wait on */
   o[2]=sc(328,p[1],(U)&iov,1,(U)-1,0,0x100);
  }else o[0]=S(1,p[1],big,131072);
  sc(127,(U)&pending,8,0,0,0,0);o[1]=pending;
  sc(61,pid,(U)&status,0,0,0,0);o[3]=status;
  if(CASE==84)o[2]=S(1,p[1],big,1);
  return 0;
 }
 /* 87 sendfiles 8 KiB from a memfd into a blocking pipe that 60 KiB in
    15 pages fill: it gives the one page that fits, not waiting for more,
    as do_sendfile's splice_file_to_pipe (an alarm ends a wait). */
 if(CASE==87) {
  static char page[8192];U at=0;int queued=0;I m=sc(319,(U)"s",0,0,0,0,0);
  char *fill=(char *)sc(9,0,61440,3,0x22,(U)-1,0);
  if(m<0||S(1,m,page,8192)!=8192||sc(293,(U)p,0,0,0,0,0)!=0)return 1;
  o[0]=S(1,p[1],fill,61440);S(37,5,0,0);
  o[1]=sc(40,p[1],m,(U)&at,8192,0,0);S(37,0,0,0);
  S(16,p[0],0x541B,&queued);o[2]=queued;o[3]=(I)at;return 0;
 }
 /* 88 to 90 catch a signal with SA_RESTART while a blocking pipe write
    waits. A child holding the only read end waits until 64 KiB fill it.
    In 88 it then exits, and the 128 KiB write gives the 64 KiB with a
    caught SIGPIPE; the next write is EPIPE with another. In 89 it sleeps
    300 ms, then reads all, and a SIGALRM at 100 ms ends the waiting
    128 KiB write with the 64 KiB: a part is not restarted. In 90 the pipe
    is full before a 4 KiB write, which the same SIGALRM interrupts with
    nothing written: it restarts and finishes once the child reads. */
 if(CASE>=88&&CASE<=90) {
  int queued=0;I pid;U pause[2]={0,300000000};
  char *big=(char *)sc(9,0,131072,3,0x22,(U)-1,0);
  action((U)handler,0x10000000);
  if(sc(293,(U)p,0,0,0,0,0)!=0)return 1;
  if(CASE==90)S(1,p[1],big,65536);
  pid=S(57,0,0,0);
  if(pid==0){
   closefd(p[1]);
   while(CASE!=90&&S(16,p[0],0x541B,&queued)==0&&queued<65536)S(24,0,0,0);
   if(CASE!=88){S(35,pause,0,0);while(S(0,p[0],big,65536)>0){}}
   S(60,0,0,0);__builtin_unreachable();
  }
  closefd(p[0]);
  {U sigpipe[4]={(U)handler,0x14000000,(U)restorer,0};sc(13,13,(U)sigpipe,0,8,0,0);}
  if(CASE!=88)alarm_us(100000);
  o[0]=S(1,p[1],big,CASE==90?4096:131072);o[1]=signals;
  o[2]=CASE==88?S(1,p[1],big,1):0;o[3]=signals;
  closefd(p[1]);sc(61,pid,0,0,0,0,0);
  return 0;
 }
 /* An edge-triggered wait on an AF_UNIX listener: a connection that comes
    after one was accepted is an edge, and an accept is none. */
 if(id==91){static unsigned short name[56]={1};int len=sizeof name;struct Ev got[1];
 d=S(41,1,1|NB,0);S(49,d,name,2);S(51,d,name,&len);S(50,d,4,0);e=ep();ctl(e,1,d,1|ET,7);
 S(42,S(41,1,1|NB,0),name,len);o[0]=wait(e,got,1,0);S(43,d,0,0);
 S(42,S(41,1,1|NB,0),name,len);o[1]=wait(e,got,1,0);
 S(42,S(41,1,1|NB,0),name,len);o[2]=wait(e,got,1,0);S(43,d,0,0);o[3]=wait(e,got,1,0);return 0;}
 /* Room for a writer that no read made: a larger pipe, and a larger send
    buffer. */
 if(id==92){int q[2],size=1<<20;struct Ev got[1];static char fill[4096];
 S(293,q,NB,0);while(S(1,q[1],fill,4096)>0){}e=ep();ctl(e,1,q[1],4,7);
 o[0]=wait(e,got,1,0);S(72,q[1],1031,1<<17);o[1]=wait(e,got,1,0);
 sc(53,1,1|NB,0,(U)q,0,0);int small=8192;sc(54,q[1],1,7,(U)&small,4,0);while(S(1,q[1],fill,4096)>0){}e=ep();ctl(e,1,q[1],4,7);
 o[2]=wait(e,got,1,0);sc(54,q[1],1,7,(U)&size,4,0);o[3]=wait(e,got,1,0);return 0;}
 /* The order of the ready list: the first file listed, times ten, and the
    second. 93: eventfds, one read empty after its report, one changed after
    it woke, the same read empty and written again first, and one watched for
    output that is written and then read. The others watch the first file for
    output, take its first event, do one thing to it, write the second file
    and wait: what wakes every waiter lists the first file, though it did not
    become writable. */
 if(id>=93&&id<=99){struct Ev got[2];
 for(int n=0;n<4;n++){I a=-1,c=event(0,NB);int q[2]={-1,-1};unsigned mask=4;e=ep();
 if(id==93){a=event(0,NB);if(n==3)mask=4;else mask=1;ctl(e,1,a,mask|ET,1);ctl(e,1,c,1|ET,2);
  if(n==0){put(a,1);wait(e,got,2,0);get(a,&x);put(c,1);put(a,1);}
  if(n==1){put(a,1);put(c,1);ctl(e,3,a,1|ET,1);}
  if(n==2){put(a,1);get(a,&x);put(c,1);put(a,1);ctl(e,3,a,1|ET,1);}
  if(n==3){wait(e,got,2,0);put(a,1);put(c,1);get(a,&x);}
 }else{
  I l=-1,extra=-1,came;static unsigned short name[56];int len=sizeof name;U sig=1UL<<9;
  if(id==94){sc(53,1,(n<2?1:5)|NB,0,(U)q,0,0);a=q[0];}
  if(id==95){
   if(n<2){S(293,q,NB,0);a=q[n==0];if(n==0)mask=1;}
   if(n==2){name[0]=1;l=S(41,1,1|NB,0);S(49,l,name,2);S(51,l,name,&len);S(50,l,4,0);a=S(41,1,1|NB,0);S(42,a,name,len);}
   if(n==3){sc(53,1,2|NB,0,(U)q,0,0);a=q[0];S(1,a,b,8);}
  }
  if(id==96){
   if(n<2){int num=0,zero=0;q[0]=sc(257,-100,(U)"/dev/ptmx",2|0x100|NB,0,0,0);S(16,q[0],0x40045431,&zero);S(16,q[0],0x80045430,&num);
    char path[16]="/dev/pts/";int i=9;if(num>=100)path[i++]='0'+num/100;if(num>=10)path[i++]='0'+num/10%10;path[i++]='0'+num%10;path[i]=0;
    q[1]=sc(257,-100,(U)path,2|0x100|NB,0,0,0);a=q[n];}
   else{sc(14,0,(U)&sig,0,8,0,0);U other=n==2?sig:1UL<<10;a=sc(289,-1,(U)&other,8,NB,0,0);if(n==3){S(62,S(39,0,0,0),10,0);}}
  }
  if(id==97){
   if(n==0){sc(53,1,1|NB,0,(U)q,0,0);a=q[0];}
   else{unsigned addr[4]={2,0x0100007f,0,0};len=16;l=S(41,2,1,0);S(49,l,addr,16);S(51,l,addr,&len);S(50,l,4,0);
    a=S(41,2,1,0);S(42,a,addr,16);extra=S(43,l,0,0);}
  }
  if(id==98){sc(53,1,(n<2?1:5)|NB,0,(U)q,0,0);a=q[0];mask=n%2?4|0x2000:4;S(1,a,b,8);}
  if(id==99){
   if(n==0){unsigned addr[4]={2,0x0100007f,0,0};len=16;l=S(41,2,2,0);S(49,l,addr,16);S(51,l,addr,&len);a=S(41,2,2,0);S(42,a,addr,16);}
   if(n==1){sc(53,1,2|NB,0,(U)q,0,0);a=q[0];}
   if(n>1){S(293,q,NB,0);struct{int fd;short events,revents;}w={q[1],4,0};closefd(q[0]);
    if(n==2){S(7,&w,1,0);o[2]=(U)w.revents;}
    else{ctl(e,1,q[1],1|ET,1);o[3]=wait(e,got,1,0)==1?(I)got[0].events:-1;}
    continue;}
  }
  ctl(e,1,a,mask|ET,1);ctl(e,1,c,1|ET,2);came=wait(e,got,2,0);
  if(id==94){if(n%2==0)S(48,q[1],1,0);else closefd(q[1]);}
  if(id==95){if(n<2)closefd(q[n==0?0:1]);if(n==2)closefd(l);if(n==3){unsigned short none[8]={0};S(42,q[1],none,16);}}
  if(id==96){if(n==0)closefd(q[1]);
   if(n==1){char t[64]={0};S(16,a,0x5401,t);*(unsigned*)(t+12)^=2;S(16,a,0x5402,t);}
   if(n==2)S(62,S(39,0,0,0),10,0);
   if(n==3)sc(289,a,(U)&sig,8,0,0,0);}
  if(id==97){if(n<2)S(48,a,0,0);if(n==2)S(48,extra,1,0);if(n==3)closefd(extra);}
  if(id==98)S(48,q[1],1,0);
  if(id==99){S(48,a,1,0);o[n]=(U)came*100;}
  put(c,1);
  if(id==96&&n>1)ctl(e,3,a,1|ET,1);
  if(id==98)S(0,q[1],b,8);
 }
 got[0].data=got[1].data=0;wait(e,got,2,0);o[n]=(id==99?o[n]:0)+got[0].data*10+got[1].data;}return 0;}
 /* What wakes a UDP or TCP socket without bytes: the time stamp of what it
    sent, which comes before the receiver has it, and the error of a send to a
    closed port, each as the first file listed, times ten, and the second; and
    its own shutdown for reading, of a TCP and a UDP socket drained and
    watched for input, as the events. */
 if(id==100){struct Ev got[2];unsigned addr[4]={2,0x0100007f,0,0};int len=16,stamps=2|16;
 for(int n=0;n<4;n++){I k=S(41,2,n==2?1:2,0),a=S(41,2,n==2?1:2,0),in=k;addr[0]=2;addr[1]=0x0100007f;len=16;
 S(49,k,addr,16);S(51,k,addr,&len);if(n==2)S(50,k,4,0);S(42,a,addr,16);e=ep();got[0].data=got[1].data=0;got[0].events=0;
 if(n==0){sc(54,a,1,37,(U)&stamps,4,0);ctl(e,1,a,1|ET,1);ctl(e,1,k,1|ET,2);S(1,a,b,8);}
 if(n==1){I c=event(0,NB);closefd(k);ctl(e,1,a,1|ET,1);ctl(e,1,c,1|ET,2);S(1,a,b,8);put(c,1);}
 if(n>1){if(n==2)in=S(43,k,0,0);else{unsigned own[4];len=16;S(51,a,own,&len);S(42,k,own,16);}
  ctl(e,1,in,1|ET,1);S(1,a,b,8);wait(e,got,2,1000);S(0,in,b,8);got[0].events=0;S(48,in,0,0);}
 wait(e,got,2,n<2?100:0);o[n]=n<2?got[0].data*10+got[1].data:got[0].events;}return 0;}
 /* 82 and 83 run with a stdout whose reader is gone, and report on stderr:
    a write there is EPIPE and raises SIGPIPE, which 82 blocks (pending
    after it) and 83 leaves to kill the process. */
 if(CASE>=82) {
  U blocked=1UL<<12,pending=0;struct{const char *base;U len;}iov={"b",1};
  if(CASE==82)sc(14,0,(U)&blocked,0,8,0,0);
  o[0]=S(1,1,"a",1);sc(127,(U)&pending,8,0,0,0,0);o[1]=pending;
  o[2]=S(20,1,&iov,1);o[3]=S(1,1,"",0);return 0;
 }
 if(CASE>=79) {
  e=ep();
  if(CASE==79){fd=event(2,NB|1);ctl(e,1,fd,4|ET,79);o[0]=wait(e,out,1,0);get(fd,&x);o[1]=wait(e,out,1,0);o[2]=x;o[3]=wait(e,out,1,0);return 0;}
  sc(53,1,1|NB,0,(U)p,0,0);ctl(e,1,p[0],4|ET,80);o[0]=wait(e,out,1,0);
  S(1,p[0],"abc",3);
  if(CASE==80){o[1]=wait(e,out,1,0);S(0,p[1],b,1);o[2]=wait(e,out,1,0);S(0,p[1],b,2);o[3]=wait(e,out,1,0);return 0;}
  S(1,p[0],"de",2);wait(e,out,1,0);S(0,p[1],b,3);o[1]=wait(e,out,1,0);S(0,p[1],b,1);o[2]=wait(e,out,1,0);S(0,p[1],b,1);o[3]=wait(e,out,1,0);return 0;
 }
 if(CASE>=67) {
  e=ep();
  if(CASE<=69) {
   fd=event(0,NB);ctl(e,1,fd,1|ET|(CASE==69?ONE:0),67);
   put(fd,1);o[0]=wait(e,out,1,0);put(fd,1);o[1]=wait(e,out,1,0);
   if(CASE==67){get(fd,&x);o[2]=x;return 0;}
   if(CASE==68){get(fd,&x);o[2]=wait(e,out,1,0);put(fd,3);o[3]=wait(e,out,1,0);return 0;}
   ctl(e,3,fd,1|ET|ONE,69);o[2]=wait(e,out,1,0);o[3]=wait(e,out,1,0);return 0;
  }
  if(CASE<=72) {
   o[0]=sc(53,1,1|NB,0,(U)p,0,0);ctl(e,1,p[1],1|ET|(CASE==72?ONE:0),70);
   S(1,p[0],"ab",2);I first=wait(e,out,1,0);S(1,p[0],"c",1);I second=wait(e,out,1,0);
   if(CASE==70){o[1]=first;o[2]=second;o[3]=S(0,p[1],b,3);return 0;}
   o[0]=first;o[1]=second;
   if(CASE==71){S(0,p[1],b,3);o[2]=wait(e,out,1,0);S(1,p[0],"d",1);o[3]=wait(e,out,1,0);return 0;}
   ctl(e,3,p[1],1|ET|ONE,72);o[2]=wait(e,out,1,0);o[3]=wait(e,out,1,0);return 0;
  }
  /* Handler return must restore the original mask, not the temporary one.
     Timer arrival is bounded by the syscall deadline, not a scheduling sleep. */
  action((U)handler,0);U blocked=1UL<<13,mask=0,after=0;
  if(CASE!=74)sc(14,0,(U)&blocked,0,8,0,0);
  if(CASE==75)mask=blocked;
  if(CASE==76)action(1,0);
  if(CASE==77){fd=event(1,NB);ctl(e,1,fd,1,77);}
  if(CASE<=76)alarm_us(20000);
  o[0]=sc(281,e,(U)out,CASE==78?0:1,CASE==75||CASE==76?200:500,(U)&mask,8);
  o[1]=signals;sc(14,2,0,(U)&after,8,0,0);o[2]=(after&blocked)!=0;
  alarm_us(0);return 0;
 }
 if(CASE>=64&&CASE<=66) {
  sc(53,1,1|NB,0,(U)pressure_fds,0,0);
  e=ep();ctl(e,1,pressure_fds[0],4|ET,77);
  I initially=wait(e,out,1,0),partial=0;U queued=0;
  I last=fill_stream(pressure_fds[0],&partial,&queued);
  if(CASE==64) {
   o[0]=last;o[1]=initially;o[2]=wait(e,out,1,0)==0;
   for(unsigned i=0;i<2048;i++){I r=S(0,pressure_fds[1],pressure_buffer,sizeof(pressure_buffer));if(r<0)break;}
   o[3]=wait(e,out,1,0);return 0;
  }
  if(CASE==65) {o[0]=last;o[1]=partial;o[2]=queued>0;o[3]=queued<67108864UL;return 0;}
  /* Native capacity is a host setting: compare completion and progress,
     never a fixed queue byte count or a timing guess. */
  S(72,pressure_fds[0],4,0);
  I tid=pressure_spawn(0x50f00UL|0x100000UL|0x1000000UL|0x200000UL,pressure_stack+sizeof(pressure_stack),&pressure_tid,&pressure_tid,0);
  if(tid<0){o[0]=tid;return 0;}
  __atomic_store_n(&pressure_ready,1,__ATOMIC_SEQ_CST);
  o[0]=last;o[1]=S(1,pressure_fds[0],pressure_buffer,32768)==32768;
  while(__atomic_load_n(&pressure_tid,__ATOMIC_SEQ_CST)){unsigned value=__atomic_load_n(&pressure_tid,__ATOMIC_SEQ_CST);if(value)sc(202,(U)&pressure_tid,0,value,0,0,0);}
  o[2]=__atomic_load_n(&pressure_drained,__ATOMIC_SEQ_CST)>0;o[3]=S(72,pressure_fds[0],3,0)==2;return 0;
 }
 if(CASE<16){
 fd=event(CASE==0?7:CASE==2?3:0,NB|(CASE==2?1:0));
 switch(id){
 case 0:o[0]=get(fd,&x);o[1]=x;break;
 case 1:o[0]=put(fd,2);o[1]=put(fd,3);o[2]=get(fd,&x);o[3]=x;break;
 case 2:o[0]=get(fd,&x);o[1]=x;o[2]=get(fd,&x);o[3]=x;break;
 case 3:o[0]=get(fd,&x);break;
 case 4:o[0]=put(fd,0);o[1]=get(fd,&x);break;
 case 5:o[0]=put(fd,~0UL);break;
 case 6:o[0]=put(fd,~0UL-1);o[1]=put(fd,1);o[2]=get(fd,&x);o[3]=x==~0UL-1;break;
 case 7:o[0]=S(0,fd,&x,7);break;
 case 8:o[0]=S(1,fd,&x,7);break;
 case 9:put(fd,1);o[0]=S(0,fd,1,8);break;
 case 10:o[0]=S(1,fd,1,8);break;
 case 11:o[0]=event(0,0x400000);break;
 case 12:d=S(32,fd,0,0);put(d,9);closefd(fd);o[0]=get(d,&x);o[1]=x;break;
 case 13:d=S(72,fd,0,30);S(72,d,4,0);o[0]=(S(72,fd,3,0)&NB)==0;o[1]=d>=30;break;
 case 14:d=event(0,NB|CE);o[0]=S(72,d,1,0);o[1]=(S(72,d,3,0)&NB)!=0;break;
 case 15:{struct Poll poll={(int)fd,5,0};o[0]=S(7,&poll,1,0);o[1]=poll.revents;put(fd,1);poll.revents=0;o[2]=S(7,&poll,1,0);o[3]=poll.revents;break;}
 }return 0;
 }
 if(CASE<36){
 fd=event(0,NB);e=ep();
 switch(id){
 case 16:o[0]=S(291,2,0,0);break;
 case 17:o[0]=S(213,0,0,0);break;
 case 18:o[0]=ctl(e,1,fd,1,17);put(fd,1);o[1]=wait(e,out,1,0);o[2]=out[0].events;o[3]=out[0].data;break;
 case 19:ctl(e,1,fd,1,1);put(fd,1);o[0]=wait(e,out,1,0);o[1]=wait(e,out,1,0);get(fd,&x);o[2]=wait(e,out,1,0);break;
 case 20:ctl(e,1,fd,1|ET,1);put(fd,1);o[0]=wait(e,out,1,0);o[1]=wait(e,out,1,0);get(fd,&x);put(fd,1);o[2]=wait(e,out,1,0);break;
 case 21:ctl(e,1,fd,1|ONE,1);put(fd,1);o[0]=wait(e,out,1,0);o[1]=wait(e,out,1,0);o[2]=ctl(e,3,fd,1|ONE,2);o[3]=wait(e,out,1,0);break;
 case 22:o[0]=ctl(e,1,fd,1,1);o[1]=ctl(e,1,fd,1,2);break;
 case 23:o[0]=ctl(e,3,fd,1,1);break;
 case 24:o[0]=ctl(e,2,fd,0,0);break;
 case 25:ctl(e,1,fd,1,1);o[0]=sc(233,e,2,fd,0,0,0);put(fd,1);o[1]=wait(e,out,1,0);break;
 case 26:o[0]=ctl(e,1,e,1,1);break;
 case 27:o[0]=ctl(e,1,9999,1,1);break;
 case 28:o[0]=wait(e,out,0,0);break;
 case 29:o[0]=wait(fd,out,1,0);break;
 case 30:ctl(e,1,fd,1,1);put(fd,1);o[0]=wait(e,(struct Ev*)1,1,0);break;
 case 31:d=S(32,fd,0,0);ctl(e,1,fd,1,11);closefd(fd);put(d,1);o[0]=wait(e,out,1,0);o[1]=out[0].data;closefd(d);o[2]=wait(e,out,1,0);break;
 case 32:d=S(32,fd,0,0);o[0]=ctl(e,1,fd,1,11);o[1]=ctl(e,1,d,1,22);put(fd,1);o[2]=wait(e,out,4,0);o[3]=(out[0].data+out[1].data);break;
 case 33:ctl(e,1,fd,1,11);closefd(fd);d=event(1,NB);o[0]=d==fd;o[1]=wait(e,out,1,0);o[2]=ctl(e,1,d,1,22);o[3]=wait(e,out,1,0);break;
 case 34:{I f2=event(1,NB);put(fd,1);ctl(e,1,fd,1,11);ctl(e,1,f2,1,22);o[0]=wait(e,out,1,0);U a=out[0].data;o[1]=wait(e,out,1,0);o[2]=a!=out[0].data;break;}
 case 35:{U start=now();o[0]=wait(e,out,1,20);U elapsed=now()-start;o[1]=elapsed>=15000000&&elapsed<1000000000;break;}
 }return 0;
 }
 if(CASE<48){
 o[0]=sc(53,1,1|NB|CE,0,(U)p,0,0);
 switch(id){
 case 36:o[1]=S(1,p[0],"abc",3);o[2]=S(0,p[1],b,8);o[3]=b[0]=='a'&&b[1]=='b'&&b[2]=='c';break;
 case 37:S(1,p[0],"a",1);S(1,p[1],"b",1);o[1]=S(0,p[0],b,1);o[2]=b[0];o[3]=S(0,p[1],b,1)*100;o[3]+=b[0];break;
 case 38:o[1]=S(0,p[0],b,1);break;
 case 39:S(1,p[0],"abcd",4);o[1]=S(0,p[1],b,2);o[2]=S(0,p[1],b+2,2);o[3]=b[0]=='a'&&b[3]=='d';break;
 case 40:closefd(p[0]);o[1]=S(0,p[1],b,1);break;
 case 41:{U a[4]={1,0x4000000,(U)restorer,0};sc(13,13,(U)a,0,8,0,0);closefd(p[0]);o[1]=S(1,p[1],"a",1);break;}
 case 42:o[1]=S(48,p[0],1,0);o[2]=S(0,p[1],b,1);break;
 case 43:o[1]=S(72,p[0],1,0);o[2]=(S(72,p[0],3,0)&NB)!=0;d=S(32,p[0],0,0);o[3]=S(72,d,1,0);break;
 case 44:o[1]=sc(44,p[0],(U)"xyz",3,0x4000,0,0);o[2]=sc(45,p[1],(U)b,8,0,0,0);o[3]=b[2]=='z';break;
 case 45:e=ep();ctl(e,1,p[1],1|0x2000,7);closefd(p[0]);o[1]=wait(e,out,1,0);o[2]=out[0].events;break;
 case 46:e=ep();ctl(e,1,p[1],1|ET,7);S(1,p[0],"ab",2);o[1]=wait(e,out,1,0);S(0,p[1],b,1);o[2]=wait(e,out,1,0);S(0,p[1],b,1);S(1,p[0],"c",1);o[3]=wait(e,out,1,0);break;
 case 47:S(1,p[0],"a",1);o[1]=S(0,p[1],1,1);o[2]=S(1,p[0],1,1);break;
 }return 0;
 }
 action((U)handler,0);e=ep();fd=event(0,NB);
 switch(id){
 case 48:alarm_us(20000);o[0]=wait(e,out,1,500);o[1]=signals;break;
 case 49:{U mask=1UL<<13;sc(14,0,(U)&mask,0,8,0,0);alarm_us(20000);o[0]=wait(e,out,1,200);o[1]=signals;alarm_us(0);break;}
 case 50:action(1,0);alarm_us(20000);o[0]=wait(e,out,1,200);o[1]=signals;break;
 case 51:{U mask=0;o[0]=sc(281,e,(U)out,1,0,(U)&mask,8);break;}
 case 52:d=S(41,2,1,0);o[0]=d<0?d:0;closefd(d);break;
 case 53:d=S(41,10,1,0);o[0]=d<0?d:0;closefd(d);break;
 case 54:o[0]=sc(53,2,1,0,(U)p,0,0);break;
 case 55:o[0]=sc(53,1,1,0,1,0,0);break;
 case 56:o[0]=sc(53,1,1|0x400000,0,(U)p,0,0);break;
 case 57:o[0]=ctl(e,9,fd,1,1);break;
 case 58:ctl(e,1,fd,1|ET,1);o[0]=ctl(e,3,fd,4|ET,2);o[1]=wait(e,out,1,0);o[2]=out[0].events;o[3]=out[0].data;break;
 case 59:fd=event(0,0);alarm_us(20000);o[0]=get(fd,&x);o[1]=signals;break;
 case 60:S(62,S(39,0,0,0),9,0);break;
 case 61:alarm_us(1000000);alarm_us(0);o[0]=wait(e,out,1,20);o[1]=signals;break;
 case 62:d=ep();ctl(d,1,fd,1,31);o[0]=ctl(e,1,d,1,32);put(fd,1);o[1]=wait(e,out,1,0);o[2]=out[0].events;o[3]=out[0].data;break;
 case 63:sc(53,1,1|NB,0,(U)p,0,0);closefd(p[0]);o[0]=sc(44,p[1],(U)"a",1,0x4000,0,0);break;
 }return 0;
}
void start(void){I out[4]={0};run(out);S(1,CASE==82||CASE==83?2:1,out,sizeof(out));S(231,0,0,0);__builtin_unreachable();}
__asm__(".global _start\n_start: and $-16,%rsp; call start");
