"""Benign workload scripts for RansomEye training-data collection.

Each workload function creates realistic file-system activity that the
collector captures as benign (label=0) training windows. Workloads are
designed to exercise the same I/O patterns that real user applications
produce: text editing, archiving, file copying, and binary writes.
"""
