import bpy, math, random
from mathutils import Vector
from pathlib import Path
random.seed(19)
leaf_ends=[]
out=Path(__file__).resolve().parents[1]/'assets'/'tree-scene'
bpy.ops.object.select_all(action='SELECT');bpy.ops.object.delete(use_global=False)
mat=bpy.data.materials.new('Silver ash bark');mat.diffuse_color=(.28,.29,.30,1);mat.use_nodes=True
nodes=mat.node_tree.nodes;bs=nodes.get('Principled BSDF');bs.inputs['Roughness'].default_value=.72;bs.inputs['Base Color'].default_value=(.16,.095,.046,1)
noise=nodes.new('ShaderNodeTexNoise');noise.inputs['Scale'].default_value=16;noise.inputs['Detail'].default_value=3
bump=nodes.new('ShaderNodeBump');bump.inputs['Strength'].default_value=.35;bump.inputs['Distance'].default_value=.065
tex=nodes.new('ShaderNodeNewGeometry');mapping=nodes.new('ShaderNodeVectorMath');mapping.operation='MULTIPLY';mapping.inputs[1].default_value=(3,3,.3);mat.node_tree.links.new(tex.outputs['Position'],mapping.inputs[0]);mat.node_tree.links.new(mapping.outputs['Vector'],noise.inputs['Vector']);mat.node_tree.links.new(noise.outputs['Fac'],bump.inputs['Height']);mat.node_tree.links.new(bump.outputs['Normal'],bs.inputs['Normal']);ramp=nodes.new('ShaderNodeValToRGB');ramp.color_ramp.elements[0].color=(.035,.02,.009,1);ramp.color_ramp.elements[1].color=(.22,.14,.065,1);mat.node_tree.links.new(noise.outputs['Fac'],ramp.inputs[0]);mat.node_tree.links.new(ramp.outputs[0],bs.inputs['Base Color'])
def limb(name,points,radii):
 c=bpy.data.curves.new(name,'CURVE');c.dimensions='3D';c.resolution_u=8;c.bevel_depth=1;c.bevel_resolution=3
 s=c.splines.new('BEZIER');s.bezier_points.add(len(points)-1)
 for p,co,r in zip(s.bezier_points,points,radii):p.co=co;p.radius=r;p.handle_left_type='AUTO';p.handle_right_type='AUTO'
 o=bpy.data.objects.new(name,c);bpy.context.collection.objects.link(o);o.data.materials.append(mat)
 return o
origin=Vector((2.0,0,0))
def branch(start, direction, length, radius,depth,root=False):
 direction=direction.normalized();end=start+direction*length
 mid=start+direction*length*.48+Vector((random.uniform(-.12,.12),random.uniform(-.14,.14),.04))
 limb('Exposed root' if root else 'Branch',[start,mid,end],[radius,radius*.67,max(radius*.3,.004)])
 if depth<=0:
  if not root:leaf_ends.append(end.copy())
  return
 for i in range(2 if depth<4 else 3):
  d=direction+Vector((random.uniform(-.85,.85),random.uniform(-.7,.7),random.uniform(-.45,.15) if root else random.uniform(.1,.7)))
  if root:d.z=-abs(d.z)-.12
  branch(end,d,length*random.uniform(.58,.76),radius*.53,depth-1,root)
limb('Sculpted trunk',[origin,origin+Vector((-.10,0,.65)),origin+Vector((.10,.05,1.35)),origin+Vector((0,0,2))],[.26,.22,.15,.065])
for i in range(9):
 a=i*2.399;z=.6+i*.14
 branch(origin+Vector((0,0,z)),Vector((math.cos(a)*.9,math.sin(a)*.55,.65)),random.uniform(.65,1.15),.085 if i<5 else .06,4)
for i in range(10):
 a=i*math.tau/10
 branch(origin+Vector((0,0,.05)),Vector((math.cos(a),math.sin(a)*.5,-.5)),random.uniform(.65,1.15),.12,4,True)
# Broaden and lower the crown into an oak silhouette.
for obj in bpy.context.scene.objects:
 if obj.type=='CURVE':
  for spline in obj.data.splines:
   for point in spline.bezier_points:
    if point.co.z>1:point.co.z=1+(point.co.z-1)*.7;point.co.x=2+(point.co.x-2)*1.15
for end in leaf_ends:
 if end.z>1:end.z=1+(end.z-1)*.7;end.x=2+(end.x-2)*1.15
# One summer oak, grass field, and exposed soil section below the ground line.
def material(name,color,roughness=1):
 m=bpy.data.materials.new(name);m.use_nodes=True;bs=m.node_tree.nodes.get('Principled BSDF');bs.inputs['Base Color'].default_value=(*color,1);bs.inputs['Roughness'].default_value=roughness;return m
leaves=[material('Oak leaf '+str(i),c,.65) for i,c in enumerate([(.025,.085,.009),(.045,.14,.012),(.095,.20,.02),(.13,.24,.025),(.04,.11,.012)])]
# Thousands of individually oriented lobed oak leaves, rather than solid canopy blobs.
verts=[];faces=[];mats=[]
profile=[(0,0),(.18,.34),(.27,.20),(.38,.48),(.47,.28),(.60,.43),(.70,.22),(.82,.30),(1,0),(.82,-.30),(.70,-.22),(.60,-.43),(.47,-.28),(.38,-.48),(.27,-.20),(.18,-.34)]
for end in leaf_ends:
 for k in range(135):
  az=random.random()*math.tau;dz=random.uniform(-1,1);r=random.random()**(1/3)*.46
  center=end+Vector((math.cos(az)*math.sqrt(1-dz*dz)*r,math.sin(az)*math.sqrt(1-dz*dz)*r,dz*r*.7))
  direction=Vector((random.uniform(-1,1),random.uniform(-1,1),random.uniform(-.4,.8))).normalized()
  across=direction.cross(Vector((0,0,1))).normalized();length=random.uniform(.085,.17);base=len(verts)
  verts.append(tuple(center+direction*length*.45+Vector((0,0,.012))))
  for along,width in profile:verts.append(tuple(center+direction*along*length+across*width*length))
  for n in range(len(profile)):faces.append((base,base+1+n,base+1+(n+1)%len(profile)));mats.append(random.choices(range(5),[2,4,3,1,2])[0])
mesh=bpy.data.meshes.new('Lobed oak leaves');mesh.from_pydata(verts,[],faces)
for m in leaves:mesh.materials.append(m)
for poly,index in zip(mesh.polygons,mats):poly.material_index=index
obj=bpy.data.objects.new('Individual oak leaves',mesh);bpy.context.collection.objects.link(obj)
soil=material('Rich summer soil',(.07,.035,.015))
grass=material('Summer meadow',(.10,.19,.022))
for m,colors,scale in [(soil,[(.018,.009,.004,1),(.095,.055,.023,1)],26),(grass,[(.025,.06,.009,1),(.19,.28,.038,1)],4)]:
 n=m.node_tree.nodes;l=m.node_tree.links;noise=n.new('ShaderNodeTexNoise');noise.inputs['Scale'].default_value=scale;noise.inputs['Detail'].default_value=5
 coords=n.new('ShaderNodeNewGeometry');l.new(coords.outputs['Position'],noise.inputs['Vector'])
 ramp=n.new('ShaderNodeValToRGB');ramp.color_ramp.elements[0].color=colors[0];ramp.color_ramp.elements[1].color=colors[1]
 l.new(noise.outputs['Fac'],ramp.inputs[0]);l.new(ramp.outputs[0],n['Principled BSDF'].inputs['Base Color'])
 bump=n.new('ShaderNodeBump');bump.inputs['Strength'].default_value=.6;bump.inputs['Distance'].default_value=.08;l.new(noise.outputs['Fac'],bump.inputs['Height']);l.new(bump.outputs[0],n['Principled BSDF'].inputs['Normal'])
# Terrain ends in front of the trunk so the roots remain visible below it.
verts=[(-80,-.08,0),(80,-.08,0),(80,20,0),(-80,20,0)]
mesh=bpy.data.meshes.new('Meadow');mesh.from_pydata(verts,[],[(0,1,2,3)]);mesh.materials.append(grass);o=bpy.data.objects.new('Summer field',mesh);bpy.context.collection.objects.link(o)
mesh=bpy.data.meshes.new('Earth section');mesh.from_pydata([(-80,.1,0),(80,.1,0),(80,.1,-5),(-80,.1,-5)],[],[(0,1,2,3)]);mesh.materials.append(soil);o=bpy.data.objects.new('Exposed earth',mesh);bpy.context.collection.objects.link(o)
# Small blades along the near edge give a clear ground line.
verts=[];faces=[]
for i in range(85000):
 y=(random.random()**2)*60-.05;x=random.uniform(-12-y*.3,14+y*.3);h=random.uniform(.035,.17);w=.0035;base=len(verts)
 verts.extend([(x-w,y,.005),(x+w,y,.005),(x+random.uniform(-.04,.04),y,h)]);faces.append((base,base+1,base+2))
mesh=bpy.data.meshes.new('Meadow blades');mesh.from_pydata(verts,[],faces);mesh.materials.append(grass);o=bpy.data.objects.new('Summer grass',mesh);bpy.context.collection.objects.link(o)
world=bpy.context.scene.world;world.use_nodes=True
wn=world.node_tree.nodes;wn['Background'].inputs[0].default_value=(.24,.48,.8,1);wn['Background'].inputs[1].default_value=.65
for name,loc,power,size in [('Softbox',(-1,-4,5),250,5),('Rim',(4,2,3),400,3),('Root light',(1,-3,-2),80,3)]:
 bpy.ops.object.light_add(type='AREA',location=loc);o=bpy.context.object;o.name=name;o.data.energy=power;o.data.shape='DISK';o.data.size=size;o.rotation_euler=(Vector((2,0,.2))-o.location).to_track_quat('-Z','Y').to_euler()
bpy.ops.object.light_add(type='SUN',location=(0,-4,8));sun=bpy.context.object;sun.data.energy=2.5;sun.data.angle=.08;sun.rotation_euler=(.5,-.4,-.7)
bpy.ops.object.camera_add(location=(0,-15,2.8));camera=bpy.context.object;target=Vector((0,0,.6));camera.rotation_euler=(target-camera.location).to_track_quat('-Z','Y').to_euler();camera.data.type='PERSP';camera.data.lens=43;bpy.context.scene.camera=camera
scene=bpy.context.scene;scene.render.engine='CYCLES';scene.cycles.samples=64;scene.cycles.use_denoising=True
scene.render.resolution_x=1440;scene.render.resolution_y=880;scene.render.resolution_percentage=100
scene.render.image_settings.file_format='PNG';scene.render.filepath=str(out/'root-tree.png');scene.render.film_transparent=False
scene.view_settings.view_transform='AgX'
bpy.ops.wm.save_as_mainfile(filepath=str(out/'root-tree.blend'));bpy.ops.render.render(write_still=True)

