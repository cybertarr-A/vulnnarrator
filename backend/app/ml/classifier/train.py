# train.py
import os
import argparse
from pathlib import Path
import logging
import numpy as np

from datasets import load_dataset, DatasetDict, ClassLabel
from transformers import (
    AutoTokenizer,
    DistilBertForSequenceClassification,
    TrainingArguments,
    Trainer,
    DataCollatorWithPadding,
    set_seed
)
import evaluate
import torch

logging.basicConfig(level=logging.INFO, format="%(asctime)s - [%(levelname)s] - %(message)s")
logger = logging.getLogger("vuln_classifier")

DEFAULT_MODEL = "distilbert-base-uncased"
OUTPUT_DIR = Path(os.getenv("CLASSIFIER_OUT", "backend/app/ml/classifier/output_model"))


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--train", type=str, default="data/training/classifier/train.csv")
    p.add_argument("--valid", type=str, default="data/training/classifier/valid.csv")
    p.add_argument("--test", type=str, default=None)
    p.add_argument("--model_name", type=str, default=DEFAULT_MODEL)
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--batch_size", type=int, default=16)
    p.add_argument("--lr", type=float, default=2e-5)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--output_dir", type=str, default=str(OUTPUT_DIR))
    return p.parse_args()


def load_csvs(train_path, valid_path, test_path=None):
    data_files = {}
    if train_path and Path(train_path).exists():
        data_files["train"] = train_path
    if valid_path and Path(valid_path).exists():
        data_files["validation"] = valid_path
    if test_path and Path(test_path).exists():
        data_files["test"] = test_path

    ds = load_dataset("csv", data_files=data_files)
    return ds


def preprocess(ds, tokenizer, text_col="text"):
    def tokenize_fn(examples):
        return tokenizer(examples[text_col], truncation=True, max_length=512)

    ds = ds.map(tokenize_fn, batched=True, remove_columns=[c for c in ds["train"].column_names if c != "label" and c != text_col])
    return ds


def compute_metrics(p):
    metric_acc = evaluate.load("accuracy")
    metric_f1 = evaluate.load("f1")
    metric_prec = evaluate.load("precision")
    metric_rec = evaluate.load("recall")

    preds = np.argmax(p.predictions, axis=1)
    labels = p.label_ids

    acc = metric_acc.compute(predictions=preds, references=labels)
    f1 = metric_f1.compute(predictions=preds, references=labels, average="macro")
    prec = metric_prec.compute(predictions=preds, references=labels, average="macro")
    rec = metric_rec.compute(predictions=preds, references=labels, average="macro")

    return {
        "accuracy": acc["accuracy"],
        "f1_macro": f1["f1"],
        "precision_macro": prec["precision"],
        "recall_macro": rec["recall"]
    }


def main():
    args = parse_args()
    set_seed(args.seed)

    logger.info("Loading datasets")
    ds = load_csvs(args.train, args.valid, args.test)
    # ensure label column is int
    for split in ds.keys():
        ds[split] = ds[split].map(lambda x: {"label": int(x["label"])})
    # compute label mapping if needed
    labels = sorted(set(ds["train"]["label"]))
    num_labels = len(labels)
    logger.info("Detected %d labels: %s", num_labels, labels)

    logger.info("Loading tokenizer: %s", args.model_name)
    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)

    logger.info("Tokenizing dataset")
    ds_tokenized = preprocess(ds, tokenizer, text_col="text")

    logger.info("Loading model")
    model = DistilBertForSequenceClassification.from_pretrained(
        args.model_name,
        num_labels=num_labels
    )

    data_collator = DataCollatorWithPadding(tokenizer=tokenizer)

    training_args = TrainingArguments(
        output_dir=args.output_dir,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        learning_rate=args.lr,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size,
        num_train_epochs=args.epochs,
        weight_decay=0.01,
        logging_steps=50,
        load_best_model_at_end=True,
        metric_for_best_model="f1_macro",
        push_to_hub=False,
        fp16=torch.cuda.is_available(),  # use fp16 if on GPU
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=ds_tokenized["train"],
        eval_dataset=ds_tokenized.get("validation"),
        tokenizer=tokenizer,
        data_collator=data_collator,
        compute_metrics=compute_metrics
    )

    logger.info("Starting training")
    trainer.train()

    logger.info("Training finished, saving model")
    trainer.save_model(args.output_dir)
    tokenizer.save_pretrained(args.output_dir)
    logger.info("Saved model to %s", args.output_dir)


if __name__ == "__main__":
    main()
