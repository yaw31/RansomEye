"""RF/XGBoost engineering kernel. Only explicit software fixtures are enabled.

Real corpus training requires a separately reviewed release adapter. This module
does not load CSVs, serialized estimators, current candidates or application data.
"""
from collections import Counter, deque
from dataclasses import asdict,dataclass
import hashlib
import json
import math
from pathlib import Path

from ransom_eye.features.window_builder import FEATURE_NAMES

PURPOSE='SYNTHETIC_SOFTWARE_TEST_ONLY'
SPLITS=('train','validation','sealed_test')

def require(condition,message):
    if not condition:raise ValueError(message)

def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()

def feature_vector(features):
    require(isinstance(features,dict) and set(features)==set(FEATURE_NAMES),'SIX_FEATURE_SCHEMA')
    values=[]
    for index,name in enumerate(FEATURE_NAMES):
        value=features[name]
        require(type(value) in (int,float) and math.isfinite(value) and 0<=value<=2**53,'INVALID_OR_MISSING_FEATURE:'+name)
        require(index!=0 or value<=8,'ENTROPY_RANGE')
        require(index<4 or type(value) is int,'INTEGER_FEATURE:'+name)
        values.append(value)
    return values

def validate_rows(rows,split):
    require(split in SPLITS and isinstance(rows,(list,tuple)) and len(rows)>0,'PARTITION_REQUIRED')
    ids=set();configuration=set();labels=set();group_labels={}
    for row in rows:
        require(row.get('purpose')==PURPOSE and row.get('fixture') is True,'REAL_CORPUS_NOT_ENABLED')
        require(row.get('split')==split,'WRONG_PARTITION')
        require(row.get('measurement_status')=='INPUT_APPLICABLE','ABSTAINED_INPUT')
        require(row.get('adjudication_status')=='ACCEPT','UNADJUDICATED_INPUT')
        for key in ('window_id','run_id','group_id','replica_cluster','application','configuration_sha256','specimen_sha256'):
            require(isinstance(row.get(key),str) and row[key].strip(),'IDENTITY_REQUIRED:'+key)
        for key in ('configuration_sha256','specimen_sha256'):
            require(len(row[key])==64 and all(c in '0123456789abcdef' for c in row[key]),'HASH_REQUIRED:'+key)
        require(row['window_id'] not in ids,'DUPLICATE_WINDOW');ids.add(row['window_id'])
        require(type(row.get('label')) is int and row['label'] in (0,1),'BINARY_LABEL')
        for key in ('run_id','group_id','replica_cluster','specimen_sha256'):
            identity=(key,row[key])
            require(identity not in group_labels or group_labels[identity]==row['label'],'CONFLICTING_GROUP_LABELS')
            group_labels[identity]=row['label']
        feature_vector(row['features']);labels.add(row['label']);configuration.add(row['configuration_sha256'])
    require(labels=={0,1},'BOTH_CLASSES_REQUIRED')
    require(len(configuration)==1,'MIXED_CONFIGURATIONS')
    return {'window_ids':sorted(ids),'configuration_sha256':next(iter(configuration)),
        'groups':{key:sorted({r[key] for r in rows}) for key in ('run_id','group_id','replica_cluster','specimen_sha256')},
        'rows_sha256':fingerprint(rows)}

def disjoint(left,right):
    require(left['configuration_sha256']==right['configuration_sha256'],'MIXED_CONFIGURATIONS')
    require(not set(left['window_ids'])&set(right['window_ids']),'WINDOW_LEAKAGE')
    for key in left['groups']:
        require(not set(left['groups'][key])&set(right['groups'][key]),'GROUP_LEAKAGE:'+key)

def balanced_training_view(rows,method='none',seed=42):
    """Balance ONLY an already assigned training partition, never evaluation rows.

    This existing kernel remains fixture-only. The pure selection/weight rule can
    be reused by a genuine loader after source and connected-partition validation.
    """
    validate_rows(rows,'train')
    return balance_selection(rows,method,seed)

def balance_selection(rows,method='none',seed=42):
    """Pure train-only balancing rule; callers validate the partition first."""
    require(method in ('none','benign_downsample','class_weight'),'CLASS_BALANCE_METHOD')
    require(type(seed) is int and 0<=seed<2**31,'SEED')
    counts=Counter(row['label'] for row in rows)
    chosen=list(rows)
    if method=='benign_downsample':
        require(counts[0]>=counts[1],'BENIGN_DOWNSAMPLING_REQUIRES_BENIGN_MAJORITY')
        buckets={}
        for row in rows:
            if row['label']==0:buckets.setdefault(row['group_id'],[]).append(row)
        require(counts[1]>=len(buckets),'USE_CLASS_WEIGHTS_TO_RETAIN_ALL_BENIGN_GROUPS')
        # Even coverage of training benign groups, deterministic within-group
        # hash ranking, no replacement and no movement between partitions.
        queues=deque(deque(sorted(bucket,key=lambda r:fingerprint([seed,r['window_id']])))
                     for _,bucket in sorted(buckets.items()))
        benign=[]
        while len(benign)<counts[1]:
            bucket=queues.popleft();benign.append(bucket.popleft())
            if bucket:queues.append(bucket)
        chosen=benign+[r for r in rows if r['label']==1]
    if method!='none':chosen=sorted(chosen,key=lambda r:r['window_id'])
    weights=[len(rows)/(2*counts[r['label']]) if method=='class_weight' else 1.0 for r in chosen]
    after=Counter(r['label'] for r in chosen)
    return chosen,weights,{'method':method,'seed':seed,'scope':'TRAIN_ONLY_AFTER_GROUP_SPLIT',
        'before':{str(k):counts[k] for k in (0,1)},'after':{str(k):after[k] for k in (0,1)},
        'selected_window_ids':[r['window_id'] for r in chosen],
        'selected_rows_sha256':fingerprint(chosen),'sample_weights_sha256':fingerprint(weights),
        'class_weight_totals':{str(k):sum(w for r,w in zip(chosen,weights) if r['label']==k) for k in (0,1)},
        'evaluation_sampling':'UNCHANGED','positive_duplication':False}

def probabilities(estimator,rows):
    import numpy as np
    require(list(estimator.classes_)==[0,1],'BINARY_MODEL_CLASSES')
    matrix=np.asarray([feature_vector(row['features']) for row in rows],dtype=np.float64)
    values=estimator.predict_proba(matrix)
    require(values.shape==(len(rows),2),'PROBABILITY_SHAPE')
    result=values[:,1].tolist()
    require(all(math.isfinite(p) and 0<=p<=1 for p in result),'INVALID_PROBABILITY')
    return result

def metrics(rows,values,threshold=.5):
    from sklearn.metrics import (accuracy_score,average_precision_score,balanced_accuracy_score,
        brier_score_loss,confusion_matrix,f1_score,precision_score,recall_score,roc_auc_score)
    require(len(values)==len(rows)>0,'PREDICTION_MEMBERSHIP')
    require(type(threshold) in (int,float) and math.isfinite(threshold) and 0<=threshold<=1,'THRESHOLD')
    require(all(type(p) in (int,float) and math.isfinite(p) and 0<=p<=1 for p in values),'INVALID_PROBABILITY')
    y=[row['label'] for row in rows];predicted=[int(p>=threshold) for p in values]
    require(all(type(label) is int for label in y) and set(y)=={0,1},'BOTH_CLASSES_REQUIRED')
    tn,fp,fn,tp=[int(x) for x in confusion_matrix(y,predicted,labels=[0,1]).ravel()]
    groups={}
    for row,label,prediction in zip(rows,y,predicted):groups.setdefault(row['group_id'],[]).append(int(label==prediction))
    return {'windows':len(rows),'independent_groups':len(groups),'threshold':threshold,
        'confusion':dict(tn=tn,fp=fp,fn=fn,tp=tp),'accuracy':float(accuracy_score(y,predicted)),
        'balanced_accuracy':float(balanced_accuracy_score(y,predicted)),
        'precision':float(precision_score(y,predicted,zero_division=0)),
        'recall':float(recall_score(y,predicted,zero_division=0)),
        'f1':float(f1_score(y,predicted,zero_division=0)),
        'roc_auc':float(roc_auc_score(y,values)),'average_precision':float(average_precision_score(y,values)),
        'brier':float(brier_score_loss(y,values)),'false_positive_rate':fp/(fp+tn),
        'group_macro_accuracy':sum(sum(v)/len(v) for v in groups.values())/len(groups),
        'undefined_precision_policy':'zero_when_no_predicted_positives',
        'scope':PURPOSE,'detection_effectiveness_claim':False}

@dataclass(frozen=True)
class Settings:
    seed:int=42
    rf_trees:int=100
    rf_depth:int=8
    xgb_trees:int=100
    xgb_depth:int=3
    learning_rate:float=.1

    def validate(self):
        require(type(self.seed) is int and 0<=self.seed<2**31,'SEED')
        for name,maximum in (('rf_trees',1000),('rf_depth',32),('xgb_trees',1000),('xgb_depth',16)):
            require(type(getattr(self,name)) is int and 1<=getattr(self,name)<=maximum,'BOUNDED_SETTINGS:'+name)
        require(type(self.learning_rate) in (int,float) and math.isfinite(self.learning_rate)
                and 0<self.learning_rate<=1,'LEARNING_RATE')

def estimator_hash(estimator):
    import joblib
    # Hash only locally constructed estimator state; never deserialize outside models.
    return joblib.hash(estimator,hash_name='sha1')

@dataclass(frozen=True)
class FrozenExperiment:
    manifest_json:str
    rf:object
    xgboost:object

    def manifest(self):return json.loads(self.manifest_json)

def fit_fixture_experiment(train,validation,*,sealed_rows_sha256,settings=Settings(),balance='none'):
    """Train/validation only. Sealed features/labels are not accepted by this API."""
    train_meta=validate_rows(train,'train');validation_meta=validate_rows(validation,'validation')
    disjoint(train_meta,validation_meta);settings.validate()
    require(isinstance(sealed_rows_sha256,str) and len(sealed_rows_sha256)==64
            and all(c in '0123456789abcdef' for c in sealed_rows_sha256),'SEALED_BINDING_REQUIRED')
    import numpy as np
    import sklearn,xgboost,joblib
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier
    fitted_rows,sample_weights,balance_report=balanced_training_view(train,balance,settings.seed)
    x=np.asarray([feature_vector(row['features']) for row in fitted_rows],dtype=np.float64)
    y=np.asarray([row['label'] for row in fitted_rows],dtype=np.int64)
    rf=RandomForestClassifier(n_estimators=settings.rf_trees,max_depth=settings.rf_depth,
        random_state=settings.seed,n_jobs=1)
    xgb=XGBClassifier(n_estimators=settings.xgb_trees,max_depth=settings.xgb_depth,
        learning_rate=settings.learning_rate,random_state=settings.seed,n_jobs=1,
        objective='binary:logistic',eval_metric='logloss',tree_method='hist',device='cpu')
    # Use one common weight definition; do not also set class_weight or
    # scale_pos_weight, which would multiply the correction twice.
    fit_args={} if balance!='class_weight' else {'sample_weight':np.asarray(sample_weights)}
    rf.fit(x,y,**fit_args);xgb.fit(x,y,**fit_args)
    predictions={'rf':probabilities(rf,validation),'xgboost':probabilities(xgb,validation)}
    scores={name:metrics(validation,p) for name,p in predictions.items()}
    total=sum(v['balanced_accuracy'] for v in scores.values())
    require(total>0,'VALIDATION_WEIGHTS_UNDEFINED')
    weights={name:score['balanced_accuracy']/total for name,score in scores.items()}
    combined=[weights['rf']*a+weights['xgboost']*b for a,b in zip(predictions['rf'],predictions['xgboost'])]
    scores['ensemble']=metrics(validation,combined)
    manifest={'schema':'ransomeye-model-engineering/1','purpose':PURPOSE,'training_release':False,
        'deployable':False,'feature_order':list(FEATURE_NAMES),'settings':asdict(settings),
        'reference_protocol':{'collection':'0.8.0','method':'observed-scope-corpus-1.0.0',
            'history_seconds':5,'evaluation_seconds':1},
        'research_freeze_required_before_real_use':True,
        'settings_status':'ENGINEERING_DEFAULTS_PENDING_RESEARCH_FREEZE',
        'preprocessing':'none_no_imputation','binary_threshold':.5,
        'weight_rule':'normalized_validation_balanced_accuracy','weights':weights,
        'train':train_meta,'validation':validation_meta,'sealed_rows_sha256':sealed_rows_sha256,
        'class_balance':balance_report,
        'validation_metrics':scores,'versions':{'numpy':np.__version__,'sklearn':sklearn.__version__,
            'xgboost':xgboost.__version__,'joblib':joblib.__version__},
        'model_hashes':{'rf':estimator_hash(rf),'xgboost':estimator_hash(xgb)},
        'implementation_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'model_hash_algorithm':'joblib-sha1-local-consistency-only'}
    return FrozenExperiment(json.dumps(manifest,sort_keys=True,allow_nan=False),rf,xgb)

def evaluate_sealed_fixture(experiment,rows,ledger_dir):
    """Freeze-bound, once-per-ledger software check, with failed attempts retained."""
    manifest=experiment.manifest();meta=validate_rows(rows,'sealed_test')
    require(manifest['purpose']==PURPOSE and manifest['deployable'] is False,'ENGINEERING_MANIFEST_REQUIRED')
    require(meta['rows_sha256']==manifest['sealed_rows_sha256'],'SEALED_CONTENT_CHANGED')
    disjoint(manifest['train'],meta);disjoint(manifest['validation'],meta)
    require(manifest['model_hashes']=={'rf':estimator_hash(experiment.rf),'xgboost':estimator_hash(experiment.xgboost)},'MODEL_CHANGED_AFTER_FREEZE')
    identity=fingerprint(manifest);directory=Path(ledger_dir);directory.mkdir(parents=True,exist_ok=True)
    marker=directory/(identity+'.test-use.json')
    # Exclusive creation consumes this attempt before looking at test predictions.
    with marker.open('x',encoding='utf-8') as stream:
        json.dump({'status':'CONSUMED','experiment_sha256':identity,'sealed_rows_sha256':meta['rows_sha256'],
                   'purpose':PURPOSE,'training_release':False},stream,sort_keys=True)
    values={'rf':probabilities(experiment.rf,rows),'xgboost':probabilities(experiment.xgboost,rows)}
    weights=manifest['weights']
    values['ensemble']=[weights['rf']*a+weights['xgboost']*b for a,b in zip(values['rf'],values['xgboost'])]
    return {'schema':'ransomeye-sealed-engineering-evaluation/1','purpose':PURPOSE,
        'experiment_sha256':identity,'sealed_rows_sha256':meta['rows_sha256'],
        'metrics':{name:metrics(rows,value,manifest['binary_threshold']) for name,value in values.items()},
        'training_release':False,'deployable':False,'response_authorized':False}
