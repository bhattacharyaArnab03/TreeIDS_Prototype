"""Run from TreeIDS project root. Uses the project environment plus faiss-cpu."""
import sys, yaml, faiss, numpy as np, pandas as pd
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from src.data_loader import DataLoader
from src.tree_builder import TreeBuilder
from src.tree_pruner import DynamicTreePruner
from src.llm_engine import TreeIDSReasoningEngine as Engine
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report,confusion_matrix
from sklearn.preprocessing import StandardScaler
from copy import deepcopy
faiss.omp_set_num_threads(1)
print(faiss.__version__)
cfg=yaml.safe_load(open('config/config.yaml'))
cfg['tree_pruning']['enabled']=False
for day in cfg['dataset']['files']:
 cfg['dataset']['active_day']=day
 loader=DataLoader(cfg)
 df=loader.fetch_dataset()
 labels=loader.last_ground_truth.reset_index(drop=True).str.strip()
 print('classes',day,labels.value_counts().to_dict())
 if day not in ['Friday_PortScan','Friday_Combined','Monday','Wednesday','Friday_DDoS']: continue
 for test in ([False,True] if day=='Friday_Combined' else [False]):
  y=labels!='BENIGN'
  x=df.reset_index(drop=True)
  if test:
   _,x,_,y=train_test_split(x,y,test_size=.25,random_state=42,stratify=y)
  t=TreeBuilder(cfg).build_tree(x)
  def nodes(tree):
   return {(h,k):s for h,v in tree['hosts'].items() for k,s in v['sessions'].items()}
  n=nodes(t)
  def prune(mode,F):
   c=deepcopy(cfg)
   c['tree_pruning'].update(enabled=True,mode=mode,scan_fanout_threshold=F)
   return nodes(DynamicTreePruner(c).prune(deepcopy(t)))
  a=prune('adaptive',5)
  b=prune('adaptive',10**8)
  static=prune('static',5)
  features=StandardScaler().fit_transform([[s[v] for v in ('destination_port','flow_count','total_fwd_packets','avg_duration')] for s in n.values()]).astype('float32')
  ind=faiss.IndexFlatL2(4)
  ind.add(features)
  _,idx=ind.search(features,5)
  keys=list(n)
  flat=set(b)
  for i,row in enumerate(idx):
   others=[j for j in row if j!=i][:4]
   if all(keys[j][0]==keys[i][0] for j in others):flat.add(keys[i])
  assert flat<=set(a)
  flows=[(r.src_ip,f'{r.dst_ip}:{int(r.dst_port)}') for r in x.itertuples()]
  assert set(flows)==set(n)
  print('results',day,test,len(n),len(static),len(a),len(b),len(flat),'attacks',sum(y))
  for name,kept in [('static',static),('adaptive',a),('nohost',b),('flat',flat),('all',n)]:
   retained=np.array([k in kept for k in flows])
   print(name,'retained attack/benign',sum(retained & y),sum(retained & ~y))
   if test:
    pred=[k in kept and Engine._mock_evaluation(None,n[k])['verdict']!='BENIGN' for k in flows]
    print(confusion_matrix(y,pred),classification_report(y,pred,digits=6,zero_division=0))
