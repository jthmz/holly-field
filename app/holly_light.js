// Ray integration through a conical light volume, separate from the still artwork.
function hollyLight(canvas,state){
 const gl=canvas.getContext('webgl',{antialias:false,alpha:true,premultipliedAlpha:false,depth:false,powerPreference:'low-power'});
 if(!gl)return ()=>{};
 const program=gl.createProgram();
 function shader(kind,code){
  const s=gl.createShader(kind);gl.shaderSource(s,code);gl.compileShader(s);
  if(!gl.getShaderParameter(s,gl.COMPILE_STATUS)){gl.deleteShader(s);return false}
  gl.attachShader(program,s);gl.deleteShader(s);return true
 }
 if(!shader(gl.VERTEX_SHADER,'attribute vec2 pos; varying vec2 uv; void main(){uv=pos; gl_Position=vec4(pos,0.,1.);}')||
 !shader(gl.FRAGMENT_SHADER,`
 precision highp float;
 varying vec2 uv;
 uniform float clock,energy,busy,aspect;
 uniform vec2 gaze;
 uniform vec3 light;
 float h(vec2 p){return fract(sin(dot(p,vec2(33.34,71.43)))*18535.41);}
 void main(){
   float t=clock;
   vec2 p=uv*vec2(aspect,1.);
   vec3 eye=vec3(.05*gaze,2.4);
   vec3 v=normalize(vec3(p,-2.25));
   vec3 lamp=vec3(.76*aspect+.1*sin(t*.45),1.15,-.12);
   vec3 beam=normalize(vec3(-.60+.13*sin(t*.32)+gaze.x*.19,-1.,.15));
   float scatter=0., dust=0.;
   float jitter=.12*h(gl_FragCoord.xy);
   for(int i=0;i<14;i++){
      float z=1.51+.135*float(i)+jitter;
      vec3 pos=eye+v*z;
      vec3 d=pos-lamp;
      float along=max(.02,dot(d,beam));
      float w=length(d-beam*along)/along;
      float cone=1.-smoothstep(.28,.71,w);
      float blades=d.x/(abs(d.y)+.18)*31.+.72*sin(7.*d.z+t*.66);
      float slit=pow(.5+.5*cos(blades+1.2*sin(t*.62)),5.)+.21;
      float fog=.66+.22*sin(7.*pos.z+pos.x*3.+t*.55)+.12*sin(12.*pos.x+pos.y-t);
      scatter+=cone*slit*fog/(1.+length(d)*length(d));
   }
   for(int i=0;i<4;i++){
     float l=float(i);
     vec2 cell=(p+.025*gaze*l)*(6.+l*3.1)+vec2(.12*t,.3*t)*(l+1.);
     vec2 id=floor(cell);float seed=h(id);
     float r=length(fract(cell)-vec2(.2+.6*seed,.5+.28*sin(seed*32.+t*.6)));
     dust+=smoothstep(.75,1.,seed)*exp(-r*23.)*(.67+.33*sin(seed*42.+t*2.));
   }
   float edge=smoothstep(.20,.83,length(uv-vec2(0.,.18)));
   float flare=.007/(.009+length((p-lamp.xy)*vec2(.84,1.4)));
   float amount=(.093*scatter+flare+.86*dust)*(.36+.59*edge)*(.88+energy*.86+busy*.26);
   vec3 tint=mix(light,vec3(1.),clamp(.15*scatter+dust*.4,0.,.69));
   gl_FragColor=vec4(tint,min(.78,amount));
 }`))return ()=>{};
 gl.linkProgram(program);if(!gl.getProgramParameter(program,gl.LINK_STATUS))return ()=>{};
 gl.useProgram(program);
 const buffer=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,buffer);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
 const a=gl.getAttribLocation(program,'pos');gl.enableVertexAttribArray(a);gl.vertexAttribPointer(a,2,gl.FLOAT,false,0,0);
 const uniform=name=>gl.getUniformLocation(program,name),u=['clock','energy','busy','aspect','gaze','light'].map(uniform);
 let raf,last=-1000,x=0,y=0,dx=0,dy=0,paused=false;
 const parent=canvas.parentElement;
 function move(e){const b=parent.getBoundingClientRect();dx=(e.clientX-b.left)/b.width-.5;dy=.5-(e.clientY-b.top)/b.height}
 const leave=()=>{dx=dy=0};
 parent.addEventListener('pointermove',move);parent.addEventListener('pointerleave',leave);
 function tick(ms){
   raf=requestAnimationFrame(tick);
   if(ms-last<45||document.hidden||!canvas.clientWidth)return;
   const s=state();if(!s.motion){if(!paused)gl.clear(gl.COLOR_BUFFER_BIT);paused=true;return}
   if(s.motion===1&&ms-last<95)return;
   paused=false;last=ms;
   x+=(dx-x)*.09;y+=(dy-y)*.09;
   const aspect=canvas.clientWidth/canvas.clientHeight;
   const w=Math.min(374,canvas.clientWidth),height=Math.min(442,Math.round(w/aspect));
   if(canvas.width!==w||canvas.height!==height){canvas.width=w;canvas.height=height;gl.viewport(0,0,w,height)}
   gl.uniform1f(u[0],ms*.001);gl.uniform1f(u[1],s.voice);gl.uniform1f(u[2],s.busy?1:0);gl.uniform1f(u[3],aspect);
   gl.uniform2f(u[4],x,y);gl.uniform3fv(u[5],s.tint);
   gl.drawArrays(gl.TRIANGLES,0,3)
 }
 tick(performance.now());
 return ()=>{cancelAnimationFrame(raf);parent.removeEventListener('pointermove',move);parent.removeEventListener('pointerleave',leave);gl.clear(gl.COLOR_BUFFER_BIT);gl.deleteBuffer(buffer);gl.deleteProgram(program)}
}
